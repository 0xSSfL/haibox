"""Tests for the scoped network policy: scope rules and the gateway ruleset."""

from __future__ import annotations

import pytest

from haibox.errors import ScopeError
from haibox.models import Scope
from haibox.policy.gateway import ScopedGatewayPolicy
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

    def test_hostname_is_not_enforceable(self) -> None:
        assert classify_entry("example.com") is None

    def test_wildcard_is_not_enforceable(self) -> None:
        assert classify_entry("*.example.com") is None

    def test_url_is_not_enforceable(self) -> None:
        assert classify_entry("https://example.com/path") is None

    def test_garbage_is_not_enforceable(self) -> None:
        assert classify_entry("not a host") is None


class TestNetworkRules:
    def test_addresses_are_enforceable(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10", "198.51.100.0/24"]))
        assert len(rules.allowed) == 2
        assert rules.unenforceable == ()

    def test_hostnames_are_reported_as_unenforceable(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10", "example.com"]))
        assert len(rules.allowed) == 1
        assert rules.unenforceable == ("example.com",)

    def test_hostname_exclusions_are_reported_too(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10"], excluded=["evil.example"]))
        assert rules.unenforceable == ("evil.example",)
        assert rules.excluded == ()

    def test_rejecting_hostnames_raises_with_an_explanation(self) -> None:
        with pytest.raises(ScopeError) as excinfo:
            network_rules(_scope(allowed=["example.com"]), reject_hostnames=True)
        message = str(excinfo.value)
        assert "example.com" in message
        assert "isolated profile" in message

    def test_rejecting_hostnames_passes_for_address_scopes(self) -> None:
        rules = network_rules(_scope(allowed=["192.0.2.10"]), reject_hostnames=True)
        assert len(rules.allowed) == 1


# ---------------------------------------------------------------------------
# Gateway ruleset
# ---------------------------------------------------------------------------


def _policy(scope: Scope | None = None, **kwargs: object) -> ScopedGatewayPolicy:
    values: dict[str, object] = {
        "scope": scope or _scope(),
        "runner_subnet": "172.30.0.0/24",
        "egress_subnet": "172.31.0.0/24",
        "engagement_id": "eng-001",
    }
    values.update(kwargs)
    return ScopedGatewayPolicy(**values)  # type: ignore[arg-type]


def _ruleset(scope: Scope | None = None, **kwargs: object) -> str:
    return _policy(scope, **kwargs).generate_ruleset()


def _chain(ruleset: str, name: str) -> str:
    """Return the body of one chain of a ruleset."""

    start = ruleset.index(f"chain {name} {{")
    end = ruleset.index("\n    }", start)
    return ruleset[start:end]


def _accepts(chain: str) -> list[str]:
    return [
        line.strip()
        for line in chain.splitlines()
        if "accept" in line and "policy accept" not in line and not line.strip().startswith("#")
    ]


class TestGatewayStructure:
    def test_table_and_chains(self) -> None:
        rs = _ruleset()
        assert "table inet haibox-scope" in rs
        assert "chain forward" in rs
        assert "chain input" in rs

    def test_forward_chain_defaults_to_drop(self) -> None:
        rs = _ruleset()
        assert "type filter hook forward priority 0; policy drop;" in rs

    def test_input_chain_defaults_to_drop(self) -> None:
        rs = _ruleset()
        assert "type filter hook input priority 0; policy drop;" in rs

    def test_the_gateway_exposes_no_service(self) -> None:
        rs = _ruleset()
        # The input chain drops everything except the replies to the
        # gateway's own traffic; it exposes no service to the runner.
        assert _accepts(_chain(rs, "input")) == [
            "ct state established,related accept",
        ]


class TestGatewayScope:
    def test_allowed_destination_with_port(self) -> None:
        rs = _ruleset(_scope(allowed=["192.0.2.10"], ports=[443]))
        assert "ip daddr 192.0.2.10 tcp dport 443 accept" in rs
        assert "ip daddr 192.0.2.10 udp dport 443 accept" in rs

    def test_allowed_destination_without_ports(self) -> None:
        rs = _ruleset(_scope(allowed=["192.0.2.10"]))
        assert "ip daddr 192.0.2.10 tcp accept" in rs
        assert "ip daddr 192.0.2.10 udp accept" in rs
        assert "ip daddr 192.0.2.10 icmp type echo-request accept" in rs

    def test_exclusion_is_dropped_before_the_allowlist(self) -> None:
        rs = _ruleset(_scope(allowed=["192.0.2.0/24"], excluded=["192.0.2.7"]))
        assert rs.index('ip daddr 192.0.2.7 drop comment "excluded"') < rs.index(
            "ip daddr 192.0.2.0/24"
        )

    def test_protected_ranges_are_always_dropped(self) -> None:
        rs = _ruleset()
        assert "ip daddr 127.0.0.0/8 drop" in rs
        assert "ip daddr 169.254.0.0/16 drop" in rs
        assert "ip6 daddr fe80::/10 drop" in rs

    def test_the_egress_subnet_is_never_forwarded(self) -> None:
        rs = _ruleset()
        assert 'ip daddr 172.31.0.0/24 drop comment "egress-subnet"' in rs

    def test_ipv6_scope_entries_are_generated(self) -> None:
        rs = _ruleset(_scope(allowed=["2001:db8::1"], ports=[443]))
        assert "ip6 daddr 2001:db8::1 tcp dport 443 accept" in rs

    def test_an_empty_scope_forwards_nothing(self) -> None:
        rs = _ruleset()
        assert "Scope allowlist" in rs
        # Only the reply rule accepts anything.
        assert len(_accepts(_chain(rs, "forward"))) == 1


class TestGatewayRevocation:
    def test_replies_are_scoped_to_the_runner_subnet(self) -> None:
        rs = _ruleset()
        assert (
            'ct state established,related ip daddr 172.30.0.0/24 accept comment "reply-to-runner"'
            in rs
        )

    def test_there_is_no_blanket_established_accept(self) -> None:
        rs = _ruleset()
        forward = _chain(rs, "forward")
        assert "ct state established,related accept" not in forward


class TestGatewayFailClosed:
    def test_hostname_scope_is_rejected(self) -> None:
        with pytest.raises(ScopeError):
            _ruleset(_scope(allowed=["example.com"]))

    def test_hostname_exclusion_is_rejected(self) -> None:
        with pytest.raises(ScopeError):
            _ruleset(_scope(allowed=["192.0.2.10"], excluded=["example.com"]))
