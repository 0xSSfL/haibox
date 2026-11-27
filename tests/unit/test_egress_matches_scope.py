"""The proxy and the platform must agree on what the scope allows.

The proxy container reads the scope file without the platform's scope model
and builds its rules from the JSON.  If the two disagreed, the proxy would
enforce a different boundary than the one the operator sees, so the parity is
a test rather than an assumption.
"""

from __future__ import annotations

import json

import pytest

from haibox.egress import EgressPolicy
from haibox.errors import ScopeError
from haibox.matching import ScopeRules, TargetMatcher
from haibox.models import Scope
from haibox.scope import ScopeMatcher, scope_to_json

CASES = [
    (["10.10.20.5"], [], [443], "10.10.20.5", 443, True),
    (["10.10.20.5"], [], [443], "10.10.20.5", 8443, False),
    (["10.10.20.5"], [], [443], "10.10.20.6", 443, False),
    (["10.10.20.0/24"], [], [], "10.10.20.9", 80, True),
    (["10.10.20.0/24"], ["10.10.20.9"], [], "10.10.20.9", 80, False),
    (["10.10.20.0/24"], ["10.10.20.9"], [], "10.10.20.8", 80, True),
    ([], [], [], "10.10.20.5", 443, False),
    (["example.com"], [], [], "example.com", 443, True),
    (["example.com"], [], [], "other.test", 443, False),
    (["*.example.com"], [], [], "www.example.com", 443, True),
    (["*.example.com"], [], [], "example.com", 443, False),
]


@pytest.mark.parametrize(
    ("allowed", "excluded", "ports", "host", "port", "expected"),
    CASES,
)
def test_the_proxy_rules_match_the_platform_scope(
    allowed: list[str],
    excluded: list[str],
    ports: list[int],
    host: str,
    port: int,
    expected: bool,
) -> None:
    scope = Scope(allowed=allowed, excluded=excluded, allowed_ports=ports)
    on_disk = json.loads(scope_to_json(scope))

    platform = ScopeMatcher(scope).check(host, port)
    rules = ScopeRules.from_mapping(on_disk)
    proxy = TargetMatcher(rules).check(host, port)

    assert proxy.allowed == expected
    assert platform.allowed == proxy.allowed
    assert platform.reason == proxy.reason


def test_the_policy_reads_the_scope_file(tmp_path) -> None:
    scope = Scope(allowed=["10.10.20.5"], allowed_ports=[443])
    path = tmp_path / "scope.json"
    path.write_text(scope_to_json(scope), encoding="utf-8")

    policy = EgressPolicy.from_file(path)
    assert policy.check("10.10.20.5", 443).allowed
    assert not policy.check("10.10.20.6", 443).allowed
    assert not policy.check("10.10.20.5", 80).allowed


def test_the_policy_refuses_the_loopback_and_the_metadata_address(tmp_path) -> None:
    scope = Scope(allowed=["127.0.0.1", "169.254.169.254"], allowed_ports=[80])
    path = tmp_path / "scope.json"
    path.write_text(scope_to_json(scope), encoding="utf-8")

    policy = EgressPolicy.from_file(path)
    assert not policy.check("127.0.0.1", 80).allowed
    assert not policy.check("169.254.169.254", 80).allowed


def test_a_broken_scope_file_is_refused(tmp_path) -> None:
    path = tmp_path / "scope.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ScopeError):
        EgressPolicy.from_file(path)


@pytest.mark.parametrize(
    "host",
    [
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_an_ipv4_mapped_address_is_folded_before_the_blocked_ranges(host: str) -> None:
    """``::ffff:169.254.169.254`` is the metadata address, mapped form or not."""

    scope = Scope(allowed=[host], allowed_ports=[80])
    policy = EgressPolicy(ScopeRules.from_scope(scope))
    assert not policy.check(host, 80).allowed


def test_an_ipv4_mapped_address_is_refused_even_when_the_scope_names_it() -> None:
    scope = Scope(allowed=["::ffff:169.254.169.254"], allowed_ports=[80])
    policy = EgressPolicy(ScopeRules.from_scope(scope))
    decision = policy.check("::ffff:169.254.169.254", 80)
    assert not decision.allowed
    assert "blocked range" in decision.reason
