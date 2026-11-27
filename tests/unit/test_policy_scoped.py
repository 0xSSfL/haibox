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
from haibox.scope import ScopeMatcher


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

    def test_a_cidr_with_a_port_is_not_enforceable(self) -> None:
        """A CIDR carries no port; ``ScopeMatcher`` rejects the whole entry.

        Splitting the suffix here would make the network layer accept an entry
        the advisory matcher cannot evaluate, i.e. wider than the scope
        (ADR-0012).
        """

        assert classify_entry("10.0.0.0/8:443") is None
        assert classify_entry("192.168.0.0/16:8080") is None
        assert classify_entry("2001:db8::/32:443") is None
        assert classify_entry("[2001:db8::/32]:443") is None

    @pytest.mark.parametrize(
        "entry",
        [
            # Trailing junk after the bracket: the port must not be guessed.
            "[::1]junk",
            "[::1]]",
            "[::1]]:443",
            "[10.0.0.1]:443]",
            "[10.0.0.1]]/8",
            "[10.0.0.1]/8",
            "[10.0.0.1]:443/",
            "[10.0.0.1]::",
            # Empty, zero, out-of-range, and non-numeric ports.
            "[10.0.0.1]:",
            "[10.0.0.1]:0",
            "[10.0.0.1]:65536",
            "[10.0.0.1]:99999",
            "[10.0.0.1]:abc",
            "[10.0.0.1]:0x1bb",
            "[10.0.0.1]:\uff10",  # a non-ASCII digit is not a port
            # A port the matcher accepts but this parser would drop entirely;
            # dropping it widened the rule to every port with no error at all.
            "[10.0.0.1]:+443",
            "[::1]: 443",
            "[fe80::1%eth0]:\t443",
        ],
    )
    def test_a_malformed_bracketed_entry_is_not_enforceable(self, entry: str) -> None:
        """The bracket branch must be strict, not merely trim.

        Every one of these is rejected by ``ScopeMatcher``.  An earlier version
        ignored the remainder after ``]``, so ``[10.0.0.1]:+443`` was split into
        host ``10.0.0.1`` with **no port** while the matcher pinned port 443 —
        the generated rule accepted every port and nothing raised.
        """

        assert classify_entry(entry) is None, entry

    def test_a_well_formed_bracketed_entry_still_keeps_its_port(self) -> None:
        """The strictness must not break the valid forms."""

        assert classify_entry("[::1]:443").port == 443  # type: ignore[union-attr]
        rule = classify_entry("[2001:db8::1]:8443")
        assert rule is not None
        assert rule.port == 8443
        bare = classify_entry("[::1]")
        assert bare is not None
        assert bare.port is None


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


# ---------------------------------------------------------------------------
# Cross-layer parity
# ---------------------------------------------------------------------------

# The network layer may be *narrower* than the advisory matcher (a host name is
# refused at the network layer by design), but it must never be *wider*:
# accepting an entry the matcher cannot evaluate would enforce a scope the
# operator never authorized (ADR-0012).
_PARITY_ENTRIES = (
    "10.0.0.0/8:443",
    "192.168.0.0/16:8080",
    "2001:db8::/32:443",
    "[2001:db8::/32]:443",
    "10.0.0.1:443",
    "[::1]:443",
    "10.0.0.1",
    "2001:db8::1",
    "198.51.100.0/24",
    "10.0.0.0/8",
    "[::1]",
    "example.com",
    "*.example.com",
    "example.com:443",
    "https://10.0.0.1/x",
    "10.0.0.1:0",
    "not a host",
    "10.0.0.1:99999",
    # Bracketed forms: the branch that silently widened to every port.
    "[::1]junk",
    "[::1]]",
    "[10.0.0.1]:",
    "[10.0.0.1]:0",
    "[10.0.0.1]:65536",
    "[10.0.0.1]:abc",
    "[10.0.0.1]:+443",
    "[::1]: 443",
    "[10.0.0.1]:443/",
)


def _matcher_accepts(entry: str) -> bool:
    try:
        ScopeMatcher(_scope(allowed=[entry]))
    except ScopeError:
        return False
    return True


def _network_accepts(entry: str) -> bool:
    try:
        network_rules(_scope(allowed=[entry]), reject_hostnames=True)
    except ScopeError:
        return False
    return True


@pytest.mark.parametrize("entry", _PARITY_ENTRIES)
def test_the_network_layer_is_never_wider_than_the_matcher(entry: str) -> None:
    if _network_accepts(entry):
        assert _matcher_accepts(entry), (
            f"the network layer accepts {entry!r} but the advisory matcher "
            "rejects it, so enforcement is wider than the scope"
        )


@pytest.mark.parametrize("entry", _PARITY_ENTRIES)
def test_classification_agrees_with_network_rules(entry: str) -> None:
    """``classify_entry`` returning a rule is what makes an entry enforceable."""

    assert (classify_entry(entry) is not None) == _network_accepts(entry)
