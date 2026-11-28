"""nftables policy engine for per-engagement scope enforcement.

Each engagement bridge gets an independent nftables table (``inet
haibox-<id>``).  The table is applied *after* the Docker network is created
and *before* any runner container is started.  Applying the policy again
flushes and replaces the existing rules, so a restart cannot accumulate
duplicate rules.  Teardown removes the table so host rules remain clean.

Design principles (ADR-0003, ADR-0010, ADR-0011, ADR-0012):
- Fail closed.  A scope entry the network layer cannot express (a host name)
  raises instead of emitting a comment that reads like policy but enforces
  nothing, and ``apply()`` failing aborts the engagement.
- Verified structurally.  ``apply()`` is followed by ``verify()``, which parses
  the listing back and checks each chain block.  A lost rule, a chain whose
  policy is not ``drop``, an allowlist that names another address, or missing
  protected drops are failures, not warnings.
- Exclusions win over the allowlist (same as the advisory ScopeMatcher) and are
  emitted before it.
- Cloud-metadata (169.254.169.254), loopback, and link-local addresses are
  always dropped regardless of scope content.
- Same-bridge inter-container traffic is always permitted (runners in the
  same engagement may communicate).
- Host-bound traffic from the engagement bridge is dropped: it never reaches
  the forward hook, so it has its own rule in the input chain.
- All other traffic is dropped by the chain's default policy.

The generated rules mirror :class:`haibox.scope.ScopeMatcher` exactly, including
per-entry ports: an entry that names a port is accepted on that port only, and
an entry whose port the scope's port allow-list excludes is never accepted.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from haibox.errors import RuntimeFailure, ScopeError
from haibox.models import Scope
from haibox.policy.scope_rules import ScopeNetworkRules, network_rules

if TYPE_CHECKING:
    # Imported for annotations only.  Importing ``haibox.runtime.process``
    # eagerly would pull in ``haibox.runtime``, which imports
    # ``haibox.runtime.docker_cli``, which imports this module back: the
    # resulting cycle only resolves if ``haibox.runtime`` happens to be
    # imported first, so ``import haibox.policy`` failed on its own.
    from haibox.runtime.process import CommandRunner

_BRIDGE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")

# Addresses that must never be reachable from an engagement container.
_ALWAYS_DROP_V4: tuple[str, ...] = (
    "127.0.0.0/8",  # loopback
    "169.254.0.0/16",  # link-local (includes cloud metadata)
    "169.254.169.254",  # EC2 / GCP / Azure IMDS — explicit for clarity
)
_ALWAYS_DROP_V6: tuple[str, ...] = (
    "::1",  # IPv6 loopback
    "fe80::/10",  # IPv6 link-local
)

# Maximum engagement-ID suffix used in table/chain names.
_MAX_ID_LEN = 48
# nftables table family.
_FAMILY = "inet"

# Transport protocols a scope port applies to.  A port only means something for
# a protocol that has one; every other protocol is matched by address alone.
_PORT_PROTOS: tuple[str, ...] = ("tcp", "udp")

# The nft expression that selects traffic *without* a transport port for the
# two port protocols above, i.e. ICMP and every other IP protocol.  The
# advisory matcher treats such a target as port-less, and a port-specific
# exclusion covers a port-less target, so the policy needs the same rule shape.
_PORTLESS_MATCH = "meta l4proto != tcp meta l4proto != udp"

# Verdicts nft can print as the last token of a rule.  ``masquerade`` is a
# nat verdict: without it the shared listing parser cannot read a nat chain at
# all, because the token falls into ``extra`` and the rule looks like an
# incomplete filter rule.  The engagement table uses only filter today, but the
# parser is shared with the egress path and must not silently misread nat.
_VERDICTS = frozenset(
    {"accept", "drop", "reject", "return", "continue", "masquerade"}
)

_COMMENT_RE = re.compile(r'\scomment\s+"(?:[^"\\]|\\.)*"')
_TOKEN_RE = re.compile(r'"[^"]*"|\S+')
_TABLE_RE = re.compile(r"^table\s+(\S+)\s+(\S+)\s*\{$")
_CHAIN_RE = re.compile(r"^chain\s+(\S+)\s*\{$")
_DECL_RE = re.compile(
    r"^type\s+\S+\s+hook\s+(?P<hook>\S+)\s+priority\s+(?P<priority>.+?)\s*;"
    r"\s*policy\s+(?P<policy>\S+?)\s*;?\s*$"
)

# Chains the generator creates.  A listing that adds another one is not the
# policy that was applied.
_EXPECTED_CHAINS = ("input", "forward")


@dataclass(frozen=True)
class PolicyRule:
    """One compiled nftables rule, independent of its text form.

    ``port`` is set only together with ``proto``.  ``portless`` marks the
    matching rule for traffic that carries no transport port (ICMP and every
    other IP protocol), which only a port-specific exclusion needs.
    """

    verdict: str  # "accept" or "drop"
    comment: str
    family: str  # "ip" or "ip6"
    address: str  # an address or a CIDR, in canonical form
    proto: str | None = None
    port: int | None = None
    portless: bool = False

    def render(self) -> str:
        """Return the nft rule line (without leading indentation)."""

        if self.portless:
            body = f"{self.family} daddr {self.address} {_PORTLESS_MATCH}"
        elif self.port is not None:
            body = f"{self.family} daddr {self.address} {self.proto} dport {self.port}"
        else:
            body = f"{self.family} daddr {self.address}"
        return f'{body} {self.verdict} comment "{self.comment}"'


@dataclass(frozen=True)
class _ListedRule:
    """One rule parsed back from ``nft list table`` output."""

    raw: str
    verdict: str = ""
    family: str | None = None
    daddr: str | None = None
    proto: str | None = None
    dport: int | None = None
    portless: bool = False
    iifname: str | None = None
    iifname_negated: bool = False
    oifname: str | None = None
    oifname_negated: bool = False
    established: bool = False
    extra: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ParsedChain:
    """One chain parsed back from ``nft list table`` output."""

    name: str
    hook: str | None = None
    priority: int | None = None
    priority_text: str | None = None
    policy: str | None = None
    rules: tuple[_ListedRule, ...] = ()


# ---------------------------------------------------------------------------
# Rule compilation
# ---------------------------------------------------------------------------


def _normalise_address(value: str) -> str:
    """Canonicalise an address or CIDR so two spellings compare equal."""

    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def _rule_key(rule: PolicyRule) -> tuple[object, ...]:
    """The comparison key for a compiled rule (a comment is not policy)."""

    return (
        rule.family,
        _normalise_address(rule.address),
        rule.proto,
        rule.port,
        rule.portless,
        rule.verdict,
    )


def _listed_key(rule: _ListedRule) -> tuple[object, ...]:
    return (
        rule.family,
        None if rule.daddr is None else _normalise_address(rule.daddr),
        rule.proto,
        rule.dport,
        rule.portless,
        rule.verdict,
    )


def _protected_rules() -> tuple[PolicyRule, ...]:
    """Addresses that are dropped whatever the scope says."""

    rules = [
        PolicyRule(verdict="drop", comment="protected", family="ip", address=cidr)
        for cidr in _ALWAYS_DROP_V4
    ]
    rules.extend(
        PolicyRule(verdict="drop", comment="protected", family="ip6", address=cidr)
        for cidr in _ALWAYS_DROP_V6
    )
    return tuple(rules)


def _rule_target(rule: PolicyRule) -> str:
    """A human-readable target for a rule, used in verification messages."""

    if rule.port is not None:
        return f"{rule.address}:{rule.port}"
    return rule.address


def _exclusion_rules(network: ScopeNetworkRules) -> tuple[PolicyRule, ...]:
    """Compile scope exclusions, mirroring ``ScopeMatcher._exclusion_matches``.

    An exclusion without a port drops the whole address.  An exclusion *with* a
    port drops that port on the port protocols and also covers a port-less
    target, which is what the advisory matcher decides — so the network layer is
    never more permissive than the matcher it is supposed to enforce.
    """

    rules: list[PolicyRule] = []
    for entry in network.excluded:
        if entry.port is None:
            rules.append(
                PolicyRule(
                    verdict="drop",
                    comment="excluded",
                    family=entry.family,
                    address=entry.value,
                )
            )
            continue
        for proto in _PORT_PROTOS:
            rules.append(
                PolicyRule(
                    verdict="drop",
                    comment=f"excluded:{entry.port}/{proto}",
                    family=entry.family,
                    address=entry.value,
                    proto=proto,
                    port=entry.port,
                )
            )
        rules.append(
            PolicyRule(
                verdict="drop",
                comment=f"excluded:{entry.port}/portless",
                family=entry.family,
                address=entry.value,
                portless=True,
            )
        )
    return tuple(rules)


def _accept_rules(network: ScopeNetworkRules) -> tuple[PolicyRule, ...]:
    """Compile the scope allowlist, mirroring ``ScopeMatcher._rule_matches``.

    - an entry with an explicit port is accepted on that port only, and only
      when the scope's port allow-list is empty or contains that port — the
      matcher can never allow it otherwise, so nothing is emitted;
    - an entry without a port is accepted on the allowed ports when the scope
      defines a port allow-list, and on every port otherwise.
    """

    allowed_ports = sorted(set(network.allowed_ports))
    rules: list[PolicyRule] = []
    seen: set[tuple[object, ...]] = set()
    for entry in network.allowed:
        if entry.port is not None:
            ports: tuple[int | None, ...] = (
                (entry.port,) if not allowed_ports or entry.port in allowed_ports else ()
            )
        elif allowed_ports:
            ports = tuple(allowed_ports)
        else:
            ports = (None,)
        compiled: list[PolicyRule] = []
        for port in ports:
            if port is None:
                compiled.append(
                    PolicyRule(
                        verdict="accept",
                        comment="allowed",
                        family=entry.family,
                        address=entry.value,
                    )
                )
            else:
                compiled.extend(
                    PolicyRule(
                        verdict="accept",
                        comment=f"allowed:{port}/{proto}",
                        family=entry.family,
                        address=entry.value,
                        proto=proto,
                        port=port,
                    )
                    for proto in _PORT_PROTOS
                )
        for rule in compiled:
            key = _rule_key(rule)
            if key in seen:
                continue
            seen.add(key)
            rules.append(rule)
    return tuple(rules)


# ---------------------------------------------------------------------------
# Listing parsing
# ---------------------------------------------------------------------------


def _unquote(token: str) -> str:
    if len(token) >= 2 and token.startswith('"') and token.endswith('"'):
        return token[1:-1]
    return token


def _strip_comment(text: str) -> str:
    """Drop the trailing ``comment "..."`` clause so it cannot satisfy a check."""

    match = _COMMENT_RE.search(text)
    if match is None:
        return text.strip()
    return text[: match.start()].strip()


def _parse_rule_text(text: str) -> _ListedRule:
    """Parse one rule line into its match terms and verdict.

    The ``comment`` clause is removed first: a string that merely looks like a
    rule must never satisfy a verification check.
    """

    body = _strip_comment(text)
    tokens = _TOKEN_RE.findall(body)
    family: str | None = None
    daddr: str | None = None
    proto: str | None = None
    dport: int | None = None
    iifname: str | None = None
    iifname_negated = False
    oifname: str | None = None
    oifname_negated = False
    established = False
    excluded_protos: set[str] = set()
    verdict = ""
    extra: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        rest = tokens[index + 1 :]
        if token in ("ip", "ip6") and rest[:1] == ["daddr"] and len(rest) >= 2:
            family = token
            daddr = _unquote(rest[1])
            index += 3
            continue
        if (
            token in _PORT_PROTOS
            and rest[:1] == ["dport"]
            and len(rest) >= 2
            and rest[1].isdigit()
        ):
            proto = token
            dport = int(rest[1])
            index += 3
            continue
        if token == "meta" and rest[:2] == ["l4proto", "!="] and len(rest) >= 3:
            excluded_protos.add(rest[2])
            index += 4
            continue
        if token in ("iifname", "oifname"):
            negated = rest[:1] == ["!="]
            value_offset = 1 if negated else 0
            if len(rest) > value_offset:
                value = _unquote(rest[value_offset])
                if token == "iifname":
                    iifname, iifname_negated = value, negated
                else:
                    oifname, oifname_negated = value, negated
                index += value_offset + 2
                continue
        if token == "ct" and rest[:1] == ["state"] and len(rest) >= 2:
            states = set(rest[1].split(","))
            if "established" in states:
                established = True
                index += 3
                continue
        if token in _VERDICTS and index == len(tokens) - 1:
            verdict = token
            index += 1
            continue
        extra.append(token)
        index += 1
    return _ListedRule(
        raw=body,
        verdict=verdict,
        family=family,
        daddr=daddr,
        proto=proto,
        dport=dport,
        portless=excluded_protos == set(_PORT_PROTOS),
        iifname=iifname,
        iifname_negated=iifname_negated,
        oifname=oifname,
        oifname_negated=oifname_negated,
        established=established,
        extra=tuple(extra),
    )


def _parse_priority(text: str) -> int | None:
    """Parse the priority expression nft prints back.

    nft prints a numeric priority with the base family's name: ``priority 0``
    becomes ``priority filter`` and ``priority -10`` becomes
    ``priority filter - 10``.  Other families print ``srcnat - 10``,
    ``dstnat + 5``, ``mangle - 150``, and ``security 50``.  The earlier version
    only recognised ``filter``, so any nat-chain verification silently read the
    priority as unknown — a listing that looked parsed but was not.

    A family name is a label, not a value: it is dropped and the signed offset
    is returned.  Bare ``filter 0`` is accepted as well as canonical ``filter``.
    """

    value = text.replace(" ", "")
    families = ("filter", "srcnat", "dstnat", "mangle", "security", "raw", "output")
    for family in families:
        if value == family:
            return 0
        # nft prints a base-name offset either explicitly signed (`filter - 10`,
        # `dstnat + 5`) or bare (`security 50`, `filter 0`).  Both are offsets,
        # not absolute priorities: the name carries the base value, and only
        # the offset is comparable across spellings.
        relative = re.fullmatch(rf"{family}([+-]?\d+)", value)
        if relative is not None:
            return int(relative.group(1))
    if re.fullmatch(r"[+-]?\d+", value):
        return int(value)
    return None


def _parse_listing(listing: str) -> tuple[str | None, dict[str, _ParsedChain]]:
    """Split a ``nft list table`` listing into per-chain blocks."""

    table: str | None = None
    chains: dict[str, _ParsedChain] = {}
    depth = 0
    current: str | None = None
    hook: str | None = None
    priority: int | None = None
    priority_text: str | None = None
    policy: str | None = None
    rules: list[_ListedRule] = []

    def close_chain() -> None:
        nonlocal current, hook, priority, priority_text, policy, rules
        if current is None:
            return
        chains[current] = _ParsedChain(
            name=current,
            hook=hook,
            priority=priority,
            priority_text=priority_text,
            policy=policy,
            rules=tuple(rules),
        )
        current, hook, priority, priority_text, policy, rules = (
            None,
            None,
            None,
            None,
            None,
            [],
        )

    for raw_line in listing.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("{"):
            depth += 1
            if depth == 1:
                match = _TABLE_RE.match(line)
                if match is not None:
                    table = f"{match.group(1)} {match.group(2)}"
            elif depth == 2:
                match = _CHAIN_RE.match(line)
                if match is not None:
                    current = match.group(1)
            continue
        if line == "}":
            depth -= 1
            if depth == 1:
                close_chain()
            continue
        if depth != 2 or current is None:
            # A table-level statement, or the body of a nested block.
            continue
        if line.startswith("type ") and hook is None:
            match = _DECL_RE.match(line)
            if match is not None:
                hook = match.group("hook")
                priority_text = match.group("priority").strip()
                priority = _parse_priority(priority_text)
                policy = match.group("policy")
            continue
        rules.append(_parse_rule_text(line))
    close_chain()
    return table, chains


class NftablesPolicy:
    """Generate, apply and verify an nftables rule-set for one engagement.

    Parameters
    ----------
    scope:
        The engagement ``Scope`` (allowed targets, exclusions, allowed ports).
    bridge:
        The Docker bridge interface name (e.g. ``"br-abc123"``).  Traffic
        arriving on this interface is forwarded through the host.
    engagement_id:
        A short alphanumeric slug used as the nftables table suffix.  Must
        match ``[a-z0-9-]+`` and be at most 48 characters.
    """

    def __init__(self, scope: Scope, bridge: str, engagement_id: str) -> None:
        if not bridge or not _BRIDGE_RE.fullmatch(bridge):
            raise ValueError(f"invalid bridge interface name: {bridge!r}")
        if not engagement_id or len(engagement_id) > _MAX_ID_LEN:
            raise ValueError(
                f"engagement_id must be 1–{_MAX_ID_LEN} characters, got {engagement_id!r}"
            )
        self.scope = scope
        self.bridge = bridge
        self.engagement_id = engagement_id
        self._table = f"haibox-{engagement_id}"

    # ---------------------------------------------------------------- public

    @property
    def table_name(self) -> str:
        """The full nftables table name (without family prefix)."""
        return self._table

    def network_rules(self) -> ScopeNetworkRules:
        """The enforceable view of the scope, refusing unenforceable entries.

        ``reject_hostnames`` is always on: a name cannot be enforced at the
        network layer, and silently enforcing only the address part of a scope
        would authorize less — or, read from the operator's side, more — than
        the scope file says.
        """

        return network_rules(self.scope, reject_hostnames=True)

    def generate_ruleset(self) -> str:
        """Return a complete nftables ruleset string suitable for ``nft -f -``.

        Raises :class:`~haibox.errors.ScopeError` when the scope contains an
        entry the network layer cannot enforce.
        """

        network = self.network_rules()
        lines: list[str] = []

        lines.append(f"# HAIBOX per-engagement policy — {self.engagement_id}")
        # ``add`` is idempotent, so this creates the table on first apply and
        # leaves it in place on re-apply.  ``flush`` then clears every chain and
        # rule before the declaration below repopulates it.  Applying the same
        # ruleset twice therefore replaces the policy instead of appending
        # duplicate rules.
        lines.append(f"add table {_FAMILY} {self._table}")
        lines.append(f"flush table {_FAMILY} {self._table}")
        lines.append(f"table {_FAMILY} {self._table} {{")
        lines.append("")
        # The input chain closes the host-bound path.  Traffic from the
        # engagement bridge that is addressed to the host never reaches the
        # forward hook, so it needs its own rule: host services, the bridge
        # gateway address, Docker's embedded DNS and the metadata address are
        # all reachable there.
        lines.append("    chain input {")
        lines.append("        type filter hook input priority -10; policy accept;")
        lines.append("")
        lines.append("        # Host-bound traffic from the engagement bridge.")
        lines.append(f'        iifname "{self.bridge}" drop comment "host-bound"')
        lines.append("    }")
        lines.append("")
        lines.append("    chain forward {")
        lines.append("        type filter hook forward priority 0; policy drop;")
        lines.append("")

        # 1. Non-engagement traffic bypass (never drop unrelated host flows).
        lines.append("        # Non-engagement traffic bypass.")
        lines.append(f'        iifname != "{self.bridge}" oifname != "{self.bridge}" accept')
        lines.append("")

        # 2. Allow reply traffic that returns to the engagement bridge.  The
        #    rule is scoped to the outgoing interface: a blanket "established"
        #    accept would keep a flow alive to a destination that the scope
        #    has just revoked.
        lines.append("        # Reply traffic back to the engagement bridge.")
        lines.append(f'        ct state established,related oifname "{self.bridge}" accept')
        lines.append("")

        # 3. Inter-container: same-bridge traffic is always allowed.
        lines.append("        # Same-engagement inter-container traffic.")
        lines.append(
            f'        iifname "{self.bridge}" oifname "{self.bridge}" accept comment "same-bridge"'
        )
        lines.append("")

        # 4. Always drop protected address ranges (before the allowlist).
        lines.append("        # Protected ranges — always drop.")
        lines.extend(f"        {rule.render()}" for rule in _protected_rules())
        lines.append("")

        # 5. Explicit exclusions from scope (drop before the allowlist).
        exclusions = _exclusion_rules(network)
        if exclusions:
            lines.append("        # Scope exclusions — drop.")
            lines.extend(f"        {rule.render()}" for rule in exclusions)
            lines.append("")

        # 6. Allowlist: scope.allowed × scope.allowed_ports → accept.
        accepts = _accept_rules(network)
        if accepts:
            lines.append("        # Scope allowlist — accept.")
            lines.extend(f"        {rule.render()}" for rule in accepts)
            lines.append("")

        # 7. Implicit default drop (from the chain policy above); the comment
        #    keeps the ruleset self-documenting.
        lines.append("        # Default: drop (chain policy).")
        lines.append("    }")
        lines.append("}")
        lines.append("")

        return "\n".join(lines)

    def apply(self, runner: CommandRunner) -> None:
        """Load the ruleset into the kernel via ``nft -f -``.

        Raises :class:`~haibox.errors.RuntimeFailure` if ``nft`` fails.
        The caller *must* treat a failure as fatal and not start containers.
        """
        ruleset = self.generate_ruleset()
        result = runner.run(
            ["nft", "-f", "-"],
            input_text=ruleset,
            timeout=15,
        )
        if not result.ok:
            raise RuntimeFailure(
                f"nft policy apply failed (exit {result.returncode}):\n{result.stderr.strip()}"
            )

    def verify(self, runner: CommandRunner) -> None:
        """Read the table back and check that the policy is in force.

        ``apply`` only proves that nft accepted the ruleset.  A table that was
        created but left empty, whose chains do not default to ``drop``, whose
        allowlist names a different address, or whose protected drops are
        missing would silently allow traffic the scope forbids, so the applied
        state is read back and checked before the engagement continues.

        Raises :class:`~haibox.errors.RuntimeFailure` when the policy is not
        in force.
        """

        result = runner.run(
            ["nft", "list", "table", _FAMILY, self._table],
            timeout=10,
        )
        if not result.ok:
            raise RuntimeFailure(
                f"nft policy verification failed: the table {_FAMILY} {self._table!r} "
                f"is not loaded (exit {result.returncode}):\n"
                f"{result.stderr.strip()}"
            )
        self.verify_listing(result.stdout)

    def verify_listing(self, listing: str) -> None:
        """Check a ``nft list table`` listing against the expected policy.

        A pure function of the listing text, so it is unit-testable without
        root.  Every check is made against a parsed chain block, and the
        ``comment "..."`` clause is stripped from each rule first, so a
        rule-shaped string inside a comment cannot satisfy a check.
        """

        problems = self._listing_problems(listing)
        if problems:
            raise RuntimeFailure(
                f"nft policy verification failed for table {_FAMILY} {self._table} "
                f"(bridge {self.bridge!r}): " + "; ".join(problems)
            )

    def remove(self, runner: CommandRunner) -> None:
        """Delete the engagement table from the kernel.

        Idempotent: if the table does not exist, the error is ignored.
        """
        result = runner.run(
            ["nft", "delete", "table", _FAMILY, self._table],
            timeout=10,
        )
        if not result.ok:
            # "No such file or directory" (ENOENT) → already removed; ignore.
            stderr = result.stderr.lower()
            if "no such" not in stderr and "not found" not in stderr:
                raise RuntimeFailure(
                    f"nft policy remove failed (exit {result.returncode}):\n{result.stderr.strip()}"
                )

    # --------------------------------------------------------------- helpers

    def _structural_accept(self, rule: _ListedRule) -> str | None:
        """Classify one of the three non-scope accept rules, if it is one."""

        if rule.verdict != "accept" or rule.daddr is not None or rule.dport is not None:
            return None
        if (
            rule.iifname_negated
            and rule.iifname == self.bridge
            and rule.oifname_negated
            and rule.oifname == self.bridge
        ):
            return "bypass"
        if rule.established and rule.oifname == self.bridge and not rule.oifname_negated:
            return "reply"
        if (
            rule.iifname == self.bridge
            and not rule.iifname_negated
            and rule.oifname == self.bridge
            and not rule.oifname_negated
            and not rule.established
        ):
            return "same-bridge"
        return None

    def _listing_problems(self, listing: str) -> list[str]:
        problems: list[str] = []
        expected_table = f"{_FAMILY} {self._table}"
        table, chains = _parse_listing(listing)
        if table != expected_table:
            problems.append(
                f"the listing does not describe table {expected_table!r} (got {table!r})"
            )
            return problems

        unexpected = sorted(set(chains) - set(_EXPECTED_CHAINS))
        if unexpected:
            problems.append(f"unexpected chain(s) in the engagement table: {', '.join(unexpected)}")

        input_chain = chains.get("input")
        if input_chain is None:
            problems.append("the input chain is missing")
        else:
            problems.extend(
                self._chain_shape_problems(
                    input_chain, hook="input", priority=-10, policy="accept"
                )
            )
            if not any(
                rule.verdict == "drop"
                and rule.iifname == self.bridge
                and not rule.iifname_negated
                for rule in input_chain.rules
            ):
                problems.append(
                    f"the bridge {self.bridge!r} is not covered by a drop rule in the input chain"
                )

        forward = chains.get("forward")
        if forward is None:
            problems.append("the forward chain is missing")
            return problems
        problems.extend(
            self._chain_shape_problems(forward, hook="forward", priority=0, policy="drop")
        )

        rules = forward.rules
        keys = {_listed_key(rule) for rule in rules}

        protected = _protected_rules()
        for rule in protected:
            if _rule_key(rule) not in keys:
                problems.append(f"the protected range {rule.address!r} is not dropped")

        try:
            network = self.network_rules()
        except ScopeError as exc:
            problems.append(f"the scope cannot be verified at the network layer: {exc}")
            return problems

        exclusions = _exclusion_rules(network)
        exclusion_keys = {_rule_key(rule) for rule in exclusions}
        for rule in exclusions:
            if _rule_key(rule) not in keys:
                problems.append(f"the exclusion {_rule_target(rule)!r} is not dropped")

        accepts = _accept_rules(network)
        accept_keys = {_rule_key(rule) for rule in accepts}
        for rule in accepts:
            if _rule_key(rule) not in keys:
                if rule.port is None:
                    problems.append(f"the scope entry {rule.address!r} is not accepted")
                else:
                    problems.append(
                        f"the scope entry {rule.address!r} is not accepted on "
                        f"{rule.port}/{rule.proto}"
                    )

        structural = {
            kind
            for kind in (self._structural_accept(rule) for rule in rules)
            if kind is not None
        }
        for kind, message in (
            ("bypass", "the non-engagement bypass rule is missing"),
            ("reply", "the reply rule for the engagement bridge is missing"),
            ("same-bridge", "the same-bridge accept rule is missing"),
        ):
            if kind not in structural:
                problems.append(message)

        # An accept rule the scope does not authorize is as bad as a missing
        # one: it makes the applied policy wider than the scope file.
        for listed in rules:
            if listed.verdict != "accept":
                continue
            if self._structural_accept(listed) is not None:
                continue
            if _listed_key(listed) in accept_keys:
                continue
            problems.append(f"unexpected accept rule: {listed.raw!r}")

        # Exclusions and protected ranges must be evaluated before the
        # allowlist, otherwise an excluded address in a wider allowed CIDR is
        # accepted by the rule that comes first.
        protected_keys = {_rule_key(rule) for rule in protected}
        drop_positions = [
            index
            for index, listed in enumerate(rules)
            if listed.verdict == "drop"
            and _listed_key(listed) in (exclusion_keys | protected_keys)
        ]
        accept_positions = [
            index
            for index, listed in enumerate(rules)
            if listed.verdict == "accept" and _listed_key(listed) in accept_keys
        ]
        if drop_positions and accept_positions and max(drop_positions) > min(accept_positions):
            problems.append(
                "the protected ranges and scope exclusions do not precede the allowlist accepts"
            )

        return problems

    def _chain_shape_problems(
        self, chain: _ParsedChain, *, hook: str, priority: int, policy: str
    ) -> list[str]:
        problems: list[str] = []
        if chain.hook != hook:
            problems.append(
                f"the {chain.name} chain has hook {chain.hook!r}, expected {hook!r}"
            )
        if chain.priority != priority:
            problems.append(
                f"the {chain.name} chain has priority {chain.priority_text!r}, "
                f"expected {priority}"
            )
        if chain.policy != policy:
            if chain.name == "forward":
                problems.append(
                    f"the forward chain does not default to drop (policy {chain.policy!r})"
                )
            else:
                problems.append(
                    f"the {chain.name} chain has policy {chain.policy!r}, expected {policy!r}"
                )
        return problems
