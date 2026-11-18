"""Scope gate for command argument vectors (B7).

The gate is advisory: it only understands target literals that cannot be a
flag or a file name.  The ``scoped`` network policy is the layer that does not
depend on argv.
"""

from __future__ import annotations

import pytest

from haibox.models import Scope
from haibox.scope import check_network, preflight_argv, target_tokens


def _scope(**kwargs) -> Scope:
    defaults = {"allowed": ["10.10.20.5"], "allowed_ports": [443]}
    return Scope(**{**defaults, **kwargs})


def test_target_tokens_picks_only_unambiguous_literals() -> None:
    tokens = target_tokens(
        [
            "nmap",
            "-sV",
            "--script=http-title",
            "-oN",
            "out.txt",
            "10.10.20.5:443",
            "https://10.10.20.5/login",
            "10.0.0.0/24",
            "2001:db8::1",
            "[2001:db8::1]:8443",
            "target.local",
        ]
    )

    assert tokens == [
        "10.10.20.5:443",
        "https://10.10.20.5/login",
        "10.0.0.0/24",
        "2001:db8::1",
        "[2001:db8::1]:8443",
    ]


def test_in_scope_literal_is_allowed() -> None:
    result = preflight_argv(_scope(), ["nmap", "-sV", "10.10.20.5:443"])

    assert result.allowed
    assert len(result.decisions) == 1
    assert result.decisions[0].allowed


def test_out_of_scope_literal_is_refused() -> None:
    result = preflight_argv(_scope(), ["nmap", "-sV", "8.8.8.8"])

    assert not result.allowed
    assert "8.8.8.8" in result.violations[0]


def test_port_outside_the_allow_list_is_refused() -> None:
    result = preflight_argv(_scope(), ["curl", "https://10.10.20.5:8443/"])

    assert not result.allowed
    assert "8443" in result.violations[0]


def test_a_bare_address_needs_a_port_when_the_scope_lists_ports() -> None:
    result = preflight_argv(_scope(), ["nmap", "10.10.20.5"])

    assert not result.allowed
    assert "port is required" in result.violations[0]


def test_a_hostname_port_pair_fails_closed() -> None:
    # A hostname can never match an IP/CIDR rule, so it must be checked (and
    # refused) rather than skipped when the scope lists ports.
    tokens = target_tokens(["curl", "https://target.example/login", "target.example:443"])

    assert "target.example:443" in tokens
    preflight = preflight_argv(_scope(), ["curl", "target.example:443"])
    assert not preflight.allowed
    assert "not in the allowed scope" in preflight.violations[0]


def test_a_hostname_without_a_port_is_still_ambiguous() -> None:
    # `out.txt` and `target.local` cannot be told apart from file names, so the
    # gate stays documented as argv-only for bare hostnames.
    assert target_tokens(["nmap", "target.local"]) == []


def test_a_colon_with_a_non_numeric_suffix_is_not_a_target() -> None:
    assert target_tokens(["cat", "notes:draft.md"]) == []
    assert target_tokens(["docker", "pull", "haibox/core:latest"]) == []


def test_a_file_name_with_a_numeric_suffix_is_denied_rather_than_skipped() -> None:
    # Token shape cannot tell `report.txt:8080` from a target, so the gate keeps
    # it and fails closed: a false refusal is recoverable with --skip-scope-check,
    # a false allow is not.
    assert target_tokens(["tool", "report.txt:8080"]) == ["report.txt:8080"]
    assert not preflight_argv(_scope(), ["tool", "report.txt:8080"]).allowed


def test_a_credential_value_is_never_treated_as_a_target() -> None:
    # A secret that looks like an address must not be copied into a scope
    # decision, and from there into the command log.
    assert target_tokens(["tool", "--password", "10.10.20.5"]) == []
    assert target_tokens(["tool", "--token=10.10.20.5"]) == []


def test_a_missing_credential_value_does_not_hide_the_next_flag() -> None:
    # `--token` has no value here; `--target`'s value is a real target and must
    # still be checked, or a missing secret would silently disable the gate.
    assert target_tokens(["tool", "--token", "--target", "10.10.20.5"]) == ["10.10.20.5"]
    assert target_tokens(["tool", "--token", "-T", "10.10.20.5:443"]) == ["10.10.20.5:443"]


def test_a_command_without_targets_is_allowed() -> None:
    assert preflight_argv(_scope(), ["ls", "-la", "/workspace"]).allowed
    assert preflight_argv(_scope(), ["bash"]).allowed


def test_file_names_and_flags_are_not_targets() -> None:
    assert preflight_argv(
        _scope(allowed=["10.10.20.5"], allowed_ports=[]),
        ["nmap", "-oN", "out.txt", "10.10.20.5"],
    ).allowed


def test_contained_cidr_is_allowed_but_a_wider_one_is_refused() -> None:
    scope = _scope(allowed=["10.10.20.0/24"], allowed_ports=[])

    assert preflight_argv(scope, ["nmap", "10.10.20.0/24"]).allowed
    assert preflight_argv(scope, ["nmap", "10.10.20.128/25"]).allowed
    wider = preflight_argv(scope, ["nmap", "10.10.0.0/16"])
    assert not wider.allowed
    assert "not inside an allowed scope entry" in wider.violations[0]


def test_exclusion_inside_an_allowed_cidr_wins() -> None:
    scope = Scope(allowed=["10.0.0.0/24"], excluded=["10.0.0.5"])

    result = preflight_argv(scope, ["nmap", "10.0.0.0/24"])

    assert not result.allowed
    assert "excluded" in result.violations[0]


def test_cidr_cannot_satisfy_a_port_allow_list() -> None:
    scope = _scope(allowed=["10.10.20.0/24"], allowed_ports=[443])

    result = preflight_argv(scope, ["nmap", "10.10.20.0/24"])

    assert not result.allowed
    assert "port list" in result.violations[0]


def test_ipv6_scope_is_checked() -> None:
    scope = _scope(allowed=["2001:db8::1"], allowed_ports=[])

    assert preflight_argv(scope, ["ping6", "2001:db8::1"]).allowed
    assert not preflight_argv(scope, ["ping6", "2001:db8::2"]).allowed
    assert preflight_argv(scope, ["curl", "https://[2001:db8::1]:443/"]).allowed


def test_an_unparseable_literal_fails_closed() -> None:
    result = preflight_argv(_scope(), ["curl", "https://10.10.20.5:notaport/"])

    assert not result.allowed


@pytest.mark.parametrize(
    ("network", "allowed"),
    [
        ("10.10.20.0/24", True),
        ("10.10.20.5/32", True),
        ("10.10.21.0/24", False),
        ("10.10.0.0/16", False),
    ],
)
def test_check_network_matches_the_cidr_contract(network: str, allowed: bool) -> None:
    import ipaddress

    decision = check_network(_scope(allowed=["10.10.20.0/24"], allowed_ports=[]),
                             ipaddress.ip_network(network))

    assert decision.allowed is allowed
