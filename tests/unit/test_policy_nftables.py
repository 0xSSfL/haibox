"""Unit tests for the nftables policy engine.

These tests exercise ruleset generation and the apply/remove lifecycles.
They verify that the string output contains the expected rules and that the
fail-closed, exclusion-wins, and always-drop invariants hold.

The verification fixtures under ``TestVerify`` are *captured* ``nft list
table`` output: the ruleset was loaded with ``unshare -rn nft -f`` (a user
namespace with its own network namespace, so the host firewall is untouched)
and the listing below is what nft printed back.  Using captured output rather
than the generator's own text keeps the parser honest — nft rewrites
``priority 0`` as ``priority filter``, and a fixture the generator produces
would not prove that.
"""

from __future__ import annotations

import pytest

from haibox.errors import RuntimeFailure, ScopeError
from haibox.models import Scope
from haibox.policy.nftables import (
    _ALWAYS_DROP_V4,
    _ALWAYS_DROP_V6,
    NftablesPolicy,
)
from haibox.runtime.process import ProcessResult

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _policy(
    *,
    allowed: list[str] | None = None,
    excluded: list[str] | None = None,
    allowed_ports: list[int] | None = None,
    bridge: str = "br-test0",
    engagement_id: str = "eng-001",
) -> NftablesPolicy:
    scope = Scope(
        allowed=allowed or [],
        excluded=excluded or [],
        allowed_ports=allowed_ports or [],
    )
    return NftablesPolicy(scope=scope, bridge=bridge, engagement_id=engagement_id)


def _ruleset(**kwargs: object) -> str:
    return _policy(**kwargs).generate_ruleset()  # type: ignore[arg-type]


def _policy_lines(ruleset: str, needle: str) -> list[str]:
    """Rule lines that mention ``needle``, comments excluded."""

    return [
        line.strip()
        for line in ruleset.splitlines()
        if needle in line and not line.strip().startswith("#")
    ]


# ---------------------------------------------------------------------------
# Basic structure
# ---------------------------------------------------------------------------


class TestBasicStructure:
    def test_table_name(self) -> None:
        p = _policy(engagement_id="abc-123")
        assert p.table_name == "haibox-abc-123"

    def test_ruleset_contains_table_declaration(self) -> None:
        rs = _ruleset(engagement_id="myeng")
        assert "table inet haibox-myeng" in rs

    def test_ruleset_contains_forward_chain(self) -> None:
        rs = _ruleset()
        assert "chain forward" in rs

    def test_ruleset_has_drop_policy(self) -> None:
        rs = _ruleset()
        assert "policy drop" in rs

    def test_ruleset_contains_comment_header(self) -> None:
        rs = _ruleset(engagement_id="eng-001")
        assert "HAIBOX per-engagement policy" in rs
        assert "eng-001" in rs

    def test_ruleset_flushes_before_redeclaring_the_table(self) -> None:
        rs = _ruleset(engagement_id="myeng")
        lines = rs.splitlines()
        add_idx = lines.index("add table inet haibox-myeng")
        flush_idx = lines.index("flush table inet haibox-myeng")
        table_idx = next(
            index
            for index, line in enumerate(lines)
            if line.startswith("table inet haibox-myeng {")
        )
        assert add_idx < flush_idx < table_idx


# ---------------------------------------------------------------------------
# Empty scope → fail-closed
# ---------------------------------------------------------------------------


class TestEmptyScope:
    def test_empty_scope_has_no_target_accept_rules(self) -> None:
        rs = _ruleset()
        # Non-comment accept lines: non-engagement bypass, reply traffic, and
        # same-bridge.  Chain declarations are not rules.
        accept_lines = [
            line.strip() for line in rs.splitlines()
            if "accept" in line
            and not line.strip().startswith("#")
            and not line.strip().startswith("type filter hook")
        ]
        assert len(accept_lines) == 3, f"unexpected accept lines: {accept_lines}"
        assert any("iifname !=" in line for line in accept_lines)
        assert any("ct state established,related" in line for line in accept_lines)
        assert any('comment "same-bridge"' in line for line in accept_lines)

    def test_empty_scope_always_drop_present(self) -> None:
        rs = _ruleset()
        for cidr in _ALWAYS_DROP_V4:
            assert cidr in rs, f"always-drop CIDR missing: {cidr}"
        for cidr in _ALWAYS_DROP_V6:
            assert cidr in rs, f"always-drop IPv6 CIDR missing: {cidr}"


# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------


class TestAllowlist:
    def test_ipv4_cidr_generates_accept(self) -> None:
        rs = _ruleset(allowed=["10.0.0.0/24"])
        assert "ip daddr 10.0.0.0/24 accept" in rs

    def test_ipv6_cidr_generates_accept(self) -> None:
        rs = _ruleset(allowed=["2001:db8::/32"])
        assert "ip6 daddr 2001:db8::/32 accept" in rs

    def test_bare_ipv4_generates_accept(self) -> None:
        rs = _ruleset(allowed=["192.168.1.100"])
        assert "ip daddr 192.168.1.100 accept" in rs

    def test_bare_ipv6_generates_accept(self) -> None:
        rs = _ruleset(allowed=["::1"])
        # Even if it appears in the always-drop section, it must NOT appear as
        # an accept rule (always-drop wins because it appears first).
        # The allowlist rule for ::1 will be added, but kernel evaluates top-down;
        # here we just verify the ruleset comment is present.
        rs_lines = [line.strip() for line in rs.splitlines()]
        assert any("ip6 daddr ::1 drop" in line for line in rs_lines)

    def test_hostname_in_allowlist_is_refused(self) -> None:
        """A name cannot be enforced at L4, so generation must fail closed.

        Emitting a comment where a rule belongs produced a runner that enforced
        nothing while the operator read the scope file as fully authorized.
        """

        with pytest.raises(ScopeError, match="cannot be enforced at the network layer"):
            _ruleset(allowed=["example.com"])

    def test_allowed_ports_generates_port_specific_rules(self) -> None:
        rs = _ruleset(allowed=["10.0.1.5"], allowed_ports=[80, 443])
        assert "tcp dport 80 accept" in rs
        assert "udp dport 80 accept" in rs
        assert "tcp dport 443 accept" in rs
        assert "udp dport 443 accept" in rs

    def test_allowed_ports_no_bare_cidr_accept(self) -> None:
        """When ports are restricted, the bare CIDR accept must not appear."""

        rs = _ruleset(allowed=["10.0.1.5"], allowed_ports=[8080])
        # There must be no accept for the IP without a port qualifier.
        for line in _policy_lines(rs, "10.0.1.5"):
            if "accept" in line:
                assert "dport" in line, f"bare accept for restricted IP/CIDR found: {line!r}"


# ---------------------------------------------------------------------------
# Per-entry ports (defect: the network layer was wider than the matcher)
# ---------------------------------------------------------------------------


class TestPerEntryPorts:
    def test_entry_port_narrows_the_accept(self) -> None:
        rs = _ruleset(allowed=["192.0.2.10:8443"])
        assert "ip daddr 192.0.2.10 tcp dport 8443 accept" in rs
        assert "ip daddr 192.0.2.10 udp dport 8443 accept" in rs

    def test_entry_port_is_not_widened_to_the_port_allowlist(self) -> None:
        """The reproduced widening bug.

        ``allowed=["192.0.2.10:8443"], allowed_ports=[443]`` used to emit
        ``tcp dport 443 accept`` — accepting a port the advisory matcher denies.
        Such an entry can never match, so it must emit no accept at all.
        """

        rs = _ruleset(allowed=["192.0.2.10:8443"], allowed_ports=[443])
        for line in _policy_lines(rs, "192.0.2.10"):
            assert "accept" not in line, f"unauthorized accept rule emitted: {line!r}"
        assert "dport 443" not in rs

    def test_entry_port_inside_the_allowlist_is_accepted(self) -> None:
        rs = _ruleset(allowed=["192.0.2.10:8443"], allowed_ports=[443, 8443])
        assert "ip daddr 192.0.2.10 tcp dport 8443 accept" in rs
        for line in _policy_lines(rs, "192.0.2.10"):
            assert "dport 443" not in line, f"widened to an entry-less port: {line!r}"

    def test_entry_port_without_an_allowlist_is_accepted_on_that_port_only(self) -> None:
        rs = _ruleset(allowed=["192.0.2.10:8443"])
        for line in _policy_lines(rs, "192.0.2.10"):
            if "accept" in line:
                assert "dport 8443" in line, f"unexpected port in allowlist: {line!r}"

    def test_ipv6_entry_port_is_compiled(self) -> None:
        rs = _ruleset(allowed=["[2001:db8::1]:8443"])
        assert "ip6 daddr 2001:db8::1 tcp dport 8443 accept" in rs
        assert "ip6 daddr 2001:db8::1 udp dport 8443 accept" in rs

    def test_port_allowlist_applies_to_a_portless_entry(self) -> None:
        rs = _ruleset(allowed=["192.0.2.10"], allowed_ports=[443])
        assert "ip daddr 192.0.2.10 tcp dport 443 accept" in rs
        assert "ip daddr 192.0.2.10 udp dport 443 accept" in rs
        for line in _policy_lines(rs, "192.0.2.10"):
            assert "192.0.2.10 accept" not in line, f"portless accept rule: {line!r}"

    def test_portless_entry_without_a_port_allowlist_accepts_all_ports(self) -> None:
        rs = _ruleset(allowed=["192.0.2.10"])
        assert "ip daddr 192.0.2.10 accept" in rs


# ---------------------------------------------------------------------------
# Exclusions win over allowlist
# ---------------------------------------------------------------------------


class TestExclusionsWin:
    def test_excluded_cidr_generates_drop_before_accept(self) -> None:
        rs = _ruleset(allowed=["10.0.0.0/8"], excluded=["10.0.0.5"])
        lines = rs.splitlines()
        # Find indices.
        excl_idx = next(
            (i for i, line in enumerate(lines) if "10.0.0.5" in line and "drop" in line), None
        )
        allow_idx = next(
            (i for i, line in enumerate(lines) if "10.0.0.0/8" in line and "accept" in line), None
        )
        assert excl_idx is not None, "exclusion drop rule not found"
        assert allow_idx is not None, "allowlist accept rule not found"
        assert excl_idx < allow_idx, (
            "exclusion drop must appear before allowlist accept"
        )

    def test_excluded_hostname_is_refused(self) -> None:
        """A name exclusion enforces nothing, so it must not read as a rule."""

        with pytest.raises(ScopeError, match="cannot be enforced at the network layer"):
            _ruleset(allowed=["10.0.0.0/8"], excluded=["evil.internal"])

    def test_exclusion_with_a_port_drops_only_that_port(self) -> None:
        rs = _ruleset(allowed=["192.0.2.0/24"], excluded=["192.0.2.10:8443"])
        assert "ip daddr 192.0.2.10 tcp dport 8443 drop" in rs
        assert "ip daddr 192.0.2.10 udp dport 8443 drop" in rs
        # The address itself is still allowed on other ports.
        assert "ip daddr 192.0.2.10 drop" not in rs

    def test_exclusion_with_a_port_covers_portless_traffic(self) -> None:
        """The matcher treats a port-less target as covered by a port exclusion."""

        rs = _ruleset(allowed=["192.0.2.0/24"], excluded=["192.0.2.10:8443"])
        assert "ip daddr 192.0.2.10 meta l4proto != tcp meta l4proto != udp drop" in rs

    def test_exclusion_without_a_port_drops_the_whole_address(self) -> None:
        rs = _ruleset(allowed=["192.0.2.0/24"], excluded=["192.0.2.10"])
        assert "ip daddr 192.0.2.10 drop" in rs
        assert "dport" not in " ".join(_policy_lines(rs, "192.0.2.10"))


# ---------------------------------------------------------------------------
# Always-drop invariants
# ---------------------------------------------------------------------------


class TestAlwaysDropInvariants:
    @pytest.mark.parametrize("cidr", _ALWAYS_DROP_V4)
    def test_always_drop_v4(self, cidr: str) -> None:
        # Even when cidr is explicitly in the allowlist, the always-drop must
        # appear in the output (kernel evaluates top-down).
        rs = _ruleset(allowed=[cidr])
        assert cidr in rs

    @pytest.mark.parametrize("cidr", _ALWAYS_DROP_V6)
    def test_always_drop_v6(self, cidr: str) -> None:
        rs = _ruleset(allowed=[cidr])
        assert cidr in rs

    def test_metadata_always_dropped(self) -> None:
        rs = _ruleset(allowed=["169.254.169.254"])
        drop_lines = [
            line for line in rs.splitlines() if "169.254.169.254" in line and "drop" in line
        ]
        assert drop_lines, "cloud metadata address must have a drop rule"

    def test_loopback_always_dropped(self) -> None:
        rs = _ruleset(allowed=["127.0.0.0/8"])
        drop_lines = [line for line in rs.splitlines() if "127.0.0.0/8" in line and "drop" in line]
        assert drop_lines, "loopback range must have a drop rule"


# ---------------------------------------------------------------------------
# Inter-container (same-bridge) accept
# ---------------------------------------------------------------------------


class TestSameBridgeAccept:
    def test_same_bridge_accept_rule_present(self) -> None:
        rs = _ruleset(bridge="br-mybridge")
        assert "br-mybridge" in rs
        bridge_lines = [line for line in rs.splitlines() if "br-mybridge" in line]
        assert any("accept" in line for line in bridge_lines), (
            "same-bridge accept rule missing"
        )

    def test_same_bridge_rule_uses_iifname_and_oifname(self) -> None:
        rs = _ruleset(bridge="br-abc")
        rule_line = next(
            (line for line in rs.splitlines() if "br-abc" in line and "accept" in line), None
        )
        assert rule_line is not None
        assert "iifname" in rule_line
        assert "oifname" in rule_line


# ---------------------------------------------------------------------------
# Constructor validation
# ---------------------------------------------------------------------------


class TestConstructorValidation:
    def test_empty_bridge_raises(self) -> None:
        scope = Scope()
        with pytest.raises(ValueError, match="bridge"):
            NftablesPolicy(scope=scope, bridge="", engagement_id="x")

    def test_invalid_bridge_characters_raises(self) -> None:
        scope = Scope()
        with pytest.raises(ValueError, match="bridge"):
            NftablesPolicy(scope=scope, bridge="br;drop table", engagement_id="x")

    def test_too_long_bridge_raises(self) -> None:
        scope = Scope()
        with pytest.raises(ValueError, match="bridge"):
            NftablesPolicy(scope=scope, bridge="a" * 16, engagement_id="x")

    def test_empty_engagement_id_raises(self) -> None:
        scope = Scope()
        with pytest.raises(ValueError, match="engagement_id"):
            NftablesPolicy(scope=scope, bridge="br-x", engagement_id="")

    def test_too_long_engagement_id_raises(self) -> None:
        scope = Scope()
        with pytest.raises(ValueError, match="engagement_id"):
            NftablesPolicy(scope=scope, bridge="br-x", engagement_id="a" * 49)


# ---------------------------------------------------------------------------
# IPv4 + IPv6 both generated for dual-stack allowlist entries
# ---------------------------------------------------------------------------


class TestDualStack:
    def test_ipv4_and_ipv6_allowlist_both_generated(self) -> None:
        rs = _ruleset(allowed=["10.0.0.0/8", "2001:db8::/32"])
        assert "ip daddr 10.0.0.0/8 accept" in rs
        assert "ip6 daddr 2001:db8::/32 accept" in rs

    def test_ipv4_and_ipv6_always_drops_both_present(self) -> None:
        rs = _ruleset()
        # At least one IPv4 drop and one IPv6 drop.
        v4_drops = [line for line in rs.splitlines() if "ip daddr" in line and "drop" in line]
        v6_drops = [line for line in rs.splitlines() if "ip6 daddr" in line and "drop" in line]
        assert v4_drops, "no IPv4 drop rules"
        assert v6_drops, "no IPv6 drop rules"


# ---------------------------------------------------------------------------
# Apply and Remove lifecycle
# ---------------------------------------------------------------------------


class RecordingRunner:
    def __init__(self, result: ProcessResult | None = None) -> None:
        self.result = result or ProcessResult((), 0, "", "")
        self.calls: list[dict[str, object]] = []

    def run(
        self, args: list[str],
        *,
        timeout: int | None = None,
        capture: bool = True,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> ProcessResult:
        del capture, env
        self.calls.append({
            "args": args,
            "timeout": timeout,
            "input_text": input_text,
        })
        return self.result

    def interactive(self, args: list[str], *, env: dict[str, str] | None = None) -> int:
        del args, env
        return 0

    def which(self, program: str) -> str | None:
        return f"/usr/sbin/{program}"


class TestApplyAndRemove:
    def test_apply_success(self) -> None:
        policy = _policy(engagement_id="test-apply")
        runner = RecordingRunner()
        policy.apply(runner)

        assert len(runner.calls) == 1
        call = runner.calls[0]
        assert call["args"] == ["nft", "-f", "-"]
        assert "table inet haibox-test-apply" in str(call["input_text"])
        assert call["timeout"] == 15

    def test_apply_sends_replace_preamble(self) -> None:
        policy = _policy(engagement_id="test-apply")
        runner = RecordingRunner()
        policy.apply(runner)

        text = str(runner.calls[0]["input_text"])
        assert "add table inet haibox-test-apply" in text
        assert "flush table inet haibox-test-apply" in text

    def test_apply_failure_raises(self) -> None:
        policy = _policy()
        runner = RecordingRunner(ProcessResult(("nft",), 1, "", "Error: syntax error at table"))
        with pytest.raises(RuntimeFailure, match=r"(?s)nft policy apply failed.*syntax error"):
            policy.apply(runner)

    def test_apply_refuses_a_hostname_scope_before_touching_the_kernel(self) -> None:
        """Fail closed: no ruleset is sent when the scope cannot be enforced."""

        policy = _policy(allowed=["example.com"])
        runner = RecordingRunner()
        with pytest.raises(ScopeError):
            policy.apply(runner)
        assert runner.calls == []

    def test_remove_success(self) -> None:
        policy = _policy(engagement_id="test-rm")
        runner = RecordingRunner()
        policy.remove(runner)

        assert len(runner.calls) == 1
        call = runner.calls[0]
        assert call["args"] == ["nft", "delete", "table", "inet", "haibox-test-rm"]
        assert call["timeout"] == 10

    def test_remove_ignores_no_such_table(self) -> None:
        policy = _policy(engagement_id="test-rm-missing")
        runner = RecordingRunner(ProcessResult(("nft",), 1, "", "Error: No such file or directory"))
        # Should not raise
        policy.remove(runner)

    def test_remove_failure_raises(self) -> None:
        policy = _policy(engagement_id="test-rm-fail")
        runner = RecordingRunner(ProcessResult(("nft",), 1, "", "Error: permission denied"))
        msg = r"(?s)nft policy remove failed.*permission denied"
        with pytest.raises(RuntimeFailure, match=msg):
            policy.remove(runner)


# ---------------------------------------------------------------------------
# Host-bound traffic and verification
# ---------------------------------------------------------------------------


class TestHostBoundTraffic:
    def test_input_chain_drops_traffic_from_the_bridge(self) -> None:
        rs = _ruleset(bridge="br-abc123")
        assert "chain input" in rs
        assert 'iifname "br-abc123" drop comment "host-bound"' in rs

    def test_input_chain_precedes_the_forward_chain(self) -> None:
        rs = _ruleset()
        assert rs.index("chain input") < rs.index("chain forward")

    def test_established_traffic_is_scoped_to_the_bridge(self) -> None:
        """A blanket established accept would keep a revoked flow alive."""
        rs = _ruleset(bridge="br-abc123")
        assert 'ct state established,related oifname "br-abc123" accept' in rs
        assert "ct state established,related accept" not in rs


# A real ``nft list table inet haibox-eng1`` listing, captured after loading
# the generated ruleset inside ``unshare -rn`` (user namespace + network
# namespace; the host firewall is untouched).  Note that nft canonicalises
# ``priority 0`` as ``priority filter`` and ``priority -10`` as
# ``priority filter - 10``; the parser must accept the canonical form.
CAPTURED_LISTING = """\
table inet haibox-eng1 {
\tchain input {
\t\ttype filter hook input priority filter - 10; policy accept;
\t\tiifname "br-abc" drop comment "host-bound"
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tiifname != "br-abc" oifname != "br-abc" accept
\t\tct state established,related oifname "br-abc" accept
\t\tiifname "br-abc" oifname "br-abc" accept comment "same-bridge"
\t\tip daddr 127.0.0.0/8 drop comment "protected"
\t\tip daddr 169.254.0.0/16 drop comment "protected"
\t\tip daddr 169.254.169.254 drop comment "protected"
\t\tip6 daddr ::1 drop comment "protected"
\t\tip6 daddr fe80::/10 drop comment "protected"
\t\tip daddr 198.51.100.0/24 drop comment "excluded"
\t\tip daddr 192.0.2.10 tcp dport 443 accept comment "allowed:443/tcp"
\t\tip daddr 192.0.2.10 udp dport 443 accept comment "allowed:443/udp"
\t}
}
"""


def _captured_policy() -> NftablesPolicy:
    """A policy whose expected rules are exactly the captured listing's."""

    return NftablesPolicy(
        scope=Scope(
            allowed=["192.0.2.10"],
            excluded=["198.51.100.0/24"],
            allowed_ports=[443],
        ),
        bridge="br-abc",
        engagement_id="eng1",
    )


class TestVerify:
    def test_verify_accepts_a_policy_in_force(self) -> None:
        policy = _captured_policy()
        runner = RecordingRunner(ProcessResult(("nft",), 0, CAPTURED_LISTING, ""))
        policy.verify(runner)
        assert runner.calls[0]["args"] == [
            "nft",
            "list",
            "table",
            "inet",
            "haibox-eng1",
        ]

    def test_verify_fails_when_the_table_is_not_loaded(self) -> None:
        policy = _captured_policy()
        runner = RecordingRunner(
            ProcessResult(("nft",), 1, "", "Error: No such file or directory")
        )
        with pytest.raises(RuntimeFailure, match="not loaded"):
            policy.verify(runner)

    def test_verify_fails_when_the_listing_names_another_table(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace("haibox-eng1", "haibox-other")
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="does not describe table"):
            policy.verify(runner)

    # -- permissive structures that used to pass ---------------------------

    def test_verify_fails_when_the_forward_chain_accepts(self) -> None:
        """The malformed listing from the review: a permissive forward chain.

        ``policy drop`` still appears in the *input* chain, so a substring check
        passed.  The forward chain's own policy must be what is checked.
        """

        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            "hook forward priority filter; policy drop;",
            "hook forward priority filter; policy accept;",
        ).replace(
            '\t\tiifname "br-abc" oifname "br-abc" accept comment "same-bridge"\n',
            '\t\tiifname "br-abc" oifname "br-abc" accept comment "same-bridge"\n'
            "\t\tip daddr 0.0.0.0/0 accept\n",
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match=r"^nft policy verification failed for table "
                                                 r"inet haibox-eng1.*forward chain does not "
                                                 r"default to drop"):
            policy.verify(runner)

    def test_verify_fails_when_the_allowlist_names_another_address(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace("192.0.2.10", "203.0.113.9")
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(
            RuntimeFailure,
            match=r"inet haibox-eng1.*the scope entry '192\.0\.2\.10' is not accepted",
        ):
            policy.verify(runner)

    def test_verify_fails_when_the_allowlist_names_another_port(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace("dport 443", "dport 8443")
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="is not accepted on 443/tcp"):
            policy.verify(runner)

    def test_verify_fails_when_the_protected_ranges_are_missing(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line for line in CAPTURED_LISTING.splitlines() if "comment \"protected\"" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(
            RuntimeFailure,
            match=r"inet haibox-eng1.*the protected range '127\.0\.0\.0/8' is not dropped",
        ):
            policy.verify(runner)

    def test_verify_fails_when_only_one_protected_range_is_missing(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            '\t\tip6 daddr fe80::/10 drop comment "protected"\n', ""
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="the protected range 'fe80::/10' is not dropped"):
            policy.verify(runner)

    # -- structure ---------------------------------------------------------

    def test_verify_fails_without_the_input_chain(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line for line in CAPTURED_LISTING.splitlines() if "input" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="input chain is missing"):
            policy.verify(runner)

    def test_verify_fails_when_the_bridge_is_not_covered(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace('iifname "br-abc" drop comment "host-bound"\n', "")
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="is not covered"):
            policy.verify(runner)

    def test_verify_fails_when_the_input_hook_is_wrong(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            "type filter hook input priority filter - 10",
            "type filter hook output priority filter - 10",
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="the input chain has hook 'output'"):
            policy.verify(runner)

    def test_verify_fails_when_the_input_priority_is_wrong(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace("priority filter - 10", "priority filter")
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="the input chain has priority 'filter'"):
            policy.verify(runner)

    def test_verify_fails_when_the_same_bridge_rule_is_missing(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line for line in CAPTURED_LISTING.splitlines() if "same-bridge" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="same-bridge accept rule is missing"):
            policy.verify(runner)

    def test_verify_fails_when_the_reply_rule_is_missing(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line
            for line in CAPTURED_LISTING.splitlines()
            if "ct state established,related" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="reply rule for the engagement bridge is missing"):
            policy.verify(runner)

    def test_verify_fails_when_a_structural_rule_is_inverted(self) -> None:
        """``iifname`` without the negation would accept the wrong direction."""

        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            'iifname != "br-abc" oifname != "br-abc" accept',
            'iifname "br-abc" oifname "br-abc" accept',
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="non-engagement bypass rule is missing"):
            policy.verify(runner)

    def test_verify_fails_on_an_unexpected_accept_rule(self) -> None:
        """A wider applied policy is as bad as a narrower one."""

        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            '\t\tip daddr 192.0.2.10 udp dport 443 accept comment "allowed:443/udp"\n',
            '\t\tip daddr 192.0.2.10 udp dport 443 accept comment "allowed:443/udp"\n'
            "\t\tip daddr 192.0.2.11 accept\n",
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(
            RuntimeFailure, match=r"unexpected accept rule: 'ip daddr 192\.0\.2\.11"
        ):
            policy.verify(runner)

    def test_verify_fails_when_a_comment_imitates_a_rule(self) -> None:
        """A rule-shaped string inside a comment must not satisfy a check."""

        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            '\t\tiifname "br-abc" drop comment "host-bound"',
            '\t\t# iifname "br-abc" drop comment "host-bound"',
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="is not covered"):
            policy.verify(runner)

    def test_verify_fails_when_the_exclusion_follows_the_allowlist(self) -> None:
        """Exclusions must be evaluated first or a wider allowed CIDR wins."""

        policy = _captured_policy()
        exclude_line = '\t\tip daddr 198.51.100.0/24 drop comment "excluded"\n'
        listing = CAPTURED_LISTING.replace(exclude_line, "").replace(
            '\t\tip daddr 192.0.2.10 udp dport 443 accept comment "allowed:443/udp"\n',
            '\t\tip daddr 192.0.2.10 udp dport 443 accept comment "allowed:443/udp"\n'
            + exclude_line,
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="do not precede the allowlist accepts"):
            policy.verify(runner)

    def test_verify_fails_when_an_exclusion_is_missing(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line for line in CAPTURED_LISTING.splitlines() if "excluded" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="the exclusion '198.51.100.0/24' is not dropped"):
            policy.verify(runner)

    def test_verify_fails_on_an_unexpected_chain(self) -> None:
        policy = _captured_policy()
        listing = CAPTURED_LISTING.replace(
            '\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n',
            "\tchain extra {\n\t}\n"
            '\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n',
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure, match="unexpected chain"):
            policy.verify(runner)

    def test_failure_message_names_the_table_and_bridge(self) -> None:
        policy = _captured_policy()
        listing = "\n".join(
            line for line in CAPTURED_LISTING.splitlines() if "input" not in line
        )
        runner = RecordingRunner(ProcessResult(("nft",), 0, listing, ""))
        with pytest.raises(RuntimeFailure) as excinfo:
            policy.verify(runner)
        message = str(excinfo.value)
        assert "inet haibox-eng1" in message
        assert "br-abc" in message
