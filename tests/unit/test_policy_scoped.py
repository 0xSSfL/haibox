"""Tests for the shared scope interpretation used by the network policy.

The network layer can only enforce addresses.  Everything that decides which
scope entries are enforceable, and how a scope with unenforceable entries is
handled, lives in :mod:`haibox.policy.scope_rules` so the advisory matcher and
the nftables policy cannot drift.
"""

from __future__ import annotations

import pytest

from haibox.errors import ScopeError
from haibox.models import Scope
from haibox.policy.scope_rules import classify_entry, network_rules


def _scope(
    allowed: list[str] | None = None,
    excluded: list[str] | None = None,
    ports: list[int] | None = None,
) -> Scope:
    return Scope(
        allowed=allowed or [],
        excluded=excluded or [],
        allowed_ports=ports or [],
    )


# ---------------------------------------------------------------------------
# Scope classification
# ---------------------------------------------------------------------------


class TestClassifyEntry:
    def test_ipv4_address(self) -> None:
        rule = classify_entry("192.0.2.10")
        assert rule is not None
        assert rule.family == "ip"
        assert rule.value == "192.0.2.10"
        assert rule.port is None

    def test_ipv4_cidr(self) -> None:
        rule = classify_entry("198.51.100.0/24")
        assert rule is not None
        assert rule.family == "ip"
        assert rule.value == "198.51.100.0/24"
        assert rule.is_network

    def test_host_bits_in_a_cidr_are_cleared(self) -> None:
        rule = classify_entry("198.51.100.77/24")
        assert rule is not None
        assert rule.value == "198.51.100.0/24"

    def test_ipv6_address(self) -> None:
        rule = classify_entry("2001:db8::1")
        assert rule is not None
        assert rule.family == "ip6"

    def test_ipv6_cidr(self) -> None:
        rule = classify_entry("2001:db8::/32")
        assert rule is not None
        assert rule.family == "ip6"

    def test_address_with_port(self) -> None:
        rule = classify_entry("192.0.2.10:8443")
        assert rule is not None
        assert rule.value == "192.0.2.10"
        assert rule.port == 8443

    def test_bracketed_ipv6_with_port(self) -> None:
        rule = classify_entry("[2001:db8::1]:443")
        assert rule is not None
        assert rule.family == "ip6"
        assert rule.port == 443

    def test_bare_ipv6_is_not_split_at_a_colon(self) -> None:
        rule = classify_entry("2001:db8::1")
        assert rule is not None
        assert rule.port is None
        assert rule.value == "2001:db8::1"

    def test_hostname_is_not_enforceable(self) -> None:
        assert classify_entry("example.com") is None

    def test_wildcard_is_not_enforceable(self) -> None:
        assert classify_entry("*.example.com") is None

    def test_url_is_not_enforceable(self) -> None:
        assert classify_entry("https://example.com/path") is None

    def test_empty_entry_is_not_enforceable(self) -> None:
        assert classify_entry("   ") is None

    def test_garbage_is_not_enforceable(self) -> None:
        assert classify_entry("not a host") is None


class TestNetworkRules:
    def test_addresses_are_enforceable(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10", "198.51.100.0/24"]))
        assert len(rules.allowed) == 2
        assert rules.unenforceable == ()

    def test_allowed_ports_are_carried_through(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10"], ports=[443, 8443]))
        assert rules.allowed_ports == (443, 8443)

    def test_hostnames_are_reported_as_unenforceable(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10", "example.com"]))
        assert len(rules.allowed) == 1
        assert rules.unenforceable == ("example.com",)

    def test_hostname_exclusions_are_reported_too(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10"], excluded=["evil.example"]))
        assert rules.unenforceable == ("evil.example",)
        assert rules.excluded == ()

    def test_unenforceable_entries_are_deduplicated(self) -> None:
        rules = network_rules(_scope(allowed=["a.example", "a.example"], excluded=["a.example"]))
        assert rules.unenforceable == ("a.example",)

    def test_rejecting_hostnames_raises_with_an_explanation(self) -> None:
        with pytest.raises(ScopeError) as excinfo:
            network_rules(_scope(allowed=["example.com"]), reject_hostnames=True)
        # Compare the whole message: a substring check on a host-name lookalike
        # is both weaker and the shape CodeQL reports as incomplete URL
        # sanitization.
        assert str(excinfo.value) == (
            "the scope contains entries that cannot be enforced at the network "
            "layer: 'example.com'. A host name is resolved at scan time, so the "
            "runner could reach whatever address it resolves to. Resolve the "
            "names to addresses and pin them in the scope file, or use the "
            "isolated profile where the scope stays advisory."
        )

    def test_rejecting_hostname_exclusions_raises(self) -> None:
        with pytest.raises(ScopeError, match="evil.example"):
            network_rules(
                _scope(allowed=["192.0.2.10"], excluded=["evil.example"]),
                reject_hostnames=True,
            )

    def test_rejecting_hostnames_passes_for_address_scopes(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10"]), reject_hostnames=True)
        assert len(rules.allowed) == 1
        assert rules.unenforceable == ()

    def test_an_empty_scope_yields_no_rules(self) -> None:
        rules = network_rules(_scope())
        assert rules.allowed == ()
        assert rules.excluded == ()
        assert rules.allowed_ports == ()
