"""Scope parsing and fail-closed target matching.

Scope entries may be IP addresses, CIDR networks, hostnames, wildcard
hostnames, or URLs.  Hostnames are never resolved: an IP target only matches an
IP or CIDR entry, so DNS rebinding cannot silently widen an engagement.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from haibox.errors import ScopeError
from haibox.matching import (
    ParsedTarget,
    ScopeDecision,
    ScopeRule,
    ScopeRules,
    TargetMatcher,
    exclusion_matches,
    rule_from_entry,
)
from haibox.matching import parse_target as parse_target
from haibox.models import Scope


class ScopeMatcher:
    """Evaluate targets against one engagement scope.

    Exclusions always win, an empty allow-list denies everything, and the
    optional port allow-list is applied after the host match.  The rules
    themselves live in :mod:`haibox.matching`, which the egress proxy
    container imports directly.
    """

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._matcher = TargetMatcher(ScopeRules.from_scope(scope))

    def check(self, target: str, port: int | None = None) -> ScopeDecision:
        return self._matcher.check(target, port)

    def assert_allowed(self, target: str, port: int | None = None) -> ScopeDecision:
        return self._matcher.assert_allowed(target, port)


def load_scope(path: Path) -> Scope:
    if path.is_symlink():
        raise ScopeError(f"scope file must not be a symbolic link: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"cannot read scope file {path}: {exc}") from exc
    try:
        return Scope.model_validate(raw)
    except Exception as exc:
        raise ScopeError(f"invalid scope file {path}: {exc}") from exc


def scope_to_json(scope: Scope) -> str:
    return json.dumps(scope.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True)
class ScopeValidation:
    """Result of compiling a scope before it is written.

    ``normalised`` is the canonical form: entries are trimmed, addresses are
    canonicalised, and duplicates are dropped.  Writing only the normalised
    form keeps the on-disk file identical to what the matcher compiles.
    """

    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    normalised: Scope

    @property
    def valid(self) -> bool:
        return not self.errors


def _format_host_port(rule: ScopeRule) -> str:
    """Render a rule back to a scope entry that parses to the same target.

    ``rule_from_entry`` stores the host **without** brackets, so re-emitting
    ``host:port`` for an IPv6 literal silently changes the meaning: ``::1:443``
    is a different address than ``[::1]`` on port 443.  Wildcard entries also
    need care, because a bare ``*.example.com`` carries no port and would widen
    a port-pinned entry to every port.

    The round-trip invariant is that ``rule_from_entry(_format_host_port(r))``
    yields the same ``(kind, host, port)`` as ``r``.
    """

    if rule.kind == "ip":
        try:
            address = ipaddress.ip_address(rule.host)
        except ValueError:  # pragma: no cover - rule_from_entry guarantees this
            return f"{rule.host}:{rule.port}"
        if address.version == 6:
            return f"[{rule.host}]:{rule.port}"
    return f"{rule.host}:{rule.port}"


def _normalise_entries(field: str, entries: list[str]) -> tuple[list[str], list[str], list[str]]:
    normalised: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []
    seen: dict[tuple[str, str, int | None], str] = {}
    for entry in entries:
        try:
            rule = rule_from_entry(entry)
        except ScopeError as exc:
            errors.append(f"{field}: {entry!r}: {exc}")
            continue
        key = (rule.kind, rule.host, rule.port)
        previous = seen.get(key)
        if previous is not None:
            warnings.append(f"{field}: {entry!r} duplicates {previous!r}")
            continue
        seen[key] = entry
        canonical = rule.host
        if rule.kind == "network" and rule.network is not None:
            canonical = str(rule.network)
        elif rule.port is not None:
            canonical = _format_host_port(rule)
        normalised.append(canonical)
    return normalised, errors, warnings


def validate_scope(scope: Scope, *, allow_empty: bool = False) -> ScopeValidation:
    """Compile every entry and report what the matcher would reject later.

    Structural ``Scope`` validation only trims strings; entries are compiled
    when a target is matched.  A scope file that loads but does not compile
    therefore fails closed and silently denies every target, which is why a
    write path has to compile it first.
    """

    allowed, allowed_errors, allowed_warnings = _normalise_entries("allowed", scope.allowed)
    excluded, excluded_errors, excluded_warnings = _normalise_entries("excluded", scope.excluded)
    errors = [*allowed_errors, *excluded_errors]
    warnings = [*allowed_warnings, *excluded_warnings]
    if not allowed and not allow_empty and not allowed_errors:
        errors.append("allowed: scope has no allowed targets, so everything is denied")
    notes = scope.notes.strip()
    normalised = Scope(
        allowed=allowed,
        excluded=excluded,
        allowed_ports=scope.allowed_ports,
        notes=notes,
    )
    excluded_rules = [rule_from_entry(entry) for entry in excluded]
    for entry in allowed:
        rule = rule_from_entry(entry)
        target = ParsedTarget(host=rule.host, port=rule.port)
        if any(exclusion_matches(item, target) for item in excluded_rules):
            warnings.append(f"allowed: {entry!r} is unreachable: an exclusion wins")
    return ScopeValidation(errors=tuple(errors), warnings=tuple(warnings), normalised=normalised)


@dataclass(frozen=True)
class ScopeDiff:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    added_ports: tuple[int, ...]
    removed_ports: tuple[int, ...]
    notes_changed: bool

    @property
    def changed(self) -> bool:
        return bool(
            self.added
            or self.removed
            or self.added_ports
            or self.removed_ports
            or self.notes_changed
        )


def diff_scopes(current: Scope, proposed: Scope) -> ScopeDiff:
    """Compare two scopes after compiling them to their normalised form."""

    def entries(scope: Scope) -> tuple[set[str], set[str]]:
        allowed, errors, _ = _normalise_entries("allowed", scope.allowed)
        excluded, _, _ = _normalise_entries("excluded", scope.excluded)
        if errors:
            raise ScopeError(errors[0])
        return set(allowed), set(excluded)

    current_allowed, current_excluded = entries(current)
    proposed_allowed, proposed_excluded = entries(proposed)
    current_ports = set(current.allowed_ports)
    proposed_ports = set(proposed.allowed_ports)
    return ScopeDiff(
        added=tuple(sorted(proposed_allowed - current_allowed))
        + tuple(sorted(proposed_excluded - current_excluded)),
        removed=tuple(sorted(current_allowed - proposed_allowed))
        + tuple(sorted(current_excluded - proposed_excluded)),
        added_ports=tuple(sorted(proposed_ports - current_ports)),
        removed_ports=tuple(sorted(current_ports - proposed_ports)),
        notes_changed=current.notes.strip() != proposed.notes.strip(),
    )
