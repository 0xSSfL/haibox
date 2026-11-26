"""Scope parsing and fail-closed target matching.

Scope entries may be IP addresses, CIDR networks, hostnames, wildcard
hostnames, or URLs.  Hostnames are never resolved: an IP target only matches an
IP or CIDR entry, so DNS rebinding cannot silently widen an engagement.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from haibox.errors import ScopeError
from haibox.models import Scope


def _normalise_host(host: str) -> str:
    value = host.strip().strip("[]").rstrip(".").lower()
    if not value:
        raise ScopeError("empty host")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if "*" in value and not value.startswith("*."):
        raise ScopeError(f"unsupported wildcard host: {host!r}")
    if value.startswith("*."):
        suffix = value[2:]
        if not suffix or "*" in suffix:
            raise ScopeError(f"invalid wildcard host: {host!r}")
        return f"*.{_normalise_host(suffix)}"
    if any(ch.isspace() for ch in value) or any(ch in value for ch in "/\\@?#:"):
        raise ScopeError(f"invalid hostname: {host!r}")
    try:
        ascii_host = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid hostname: {host!r}") from exc
    if len(ascii_host) > 253:
        raise ScopeError(f"hostname is too long: {host!r}")
    for label in ascii_host.split("."):
        if not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9_-]+", label):
            raise ScopeError(f"invalid hostname: {host!r}")
    return ascii_host


@dataclass(frozen=True)
class ParsedTarget:
    host: str
    port: int | None


def parse_target(target: str, port: int | None = None) -> ParsedTarget:
    """Parse a target as a host, URL, or host:port pair."""

    value = target.strip()
    if not value:
        raise ScopeError("target must not be empty")
    parsed_port = port
    if "://" in value:
        try:
            parts = urlsplit(value)
        except ValueError as exc:
            raise ScopeError(f"invalid target URL: {target!r}") from exc
        if not parts.hostname:
            raise ScopeError(f"target has no host: {target!r}")
        host = _normalise_host(parts.hostname)
        try:
            url_port = parts.port
        except ValueError as exc:
            raise ScopeError(f"invalid port in target: {target!r}") from exc
        if url_port is not None:
            if parsed_port is not None and parsed_port != url_port:
                raise ScopeError("target port and --port disagree")
            parsed_port = url_port
    elif value.startswith("[") and "]" in value:
        host_part, _, rest = value.partition("]")
        host = _normalise_host(host_part[1:])
        if rest.startswith(":"):
            try:
                url_port = int(rest[1:])
            except ValueError as exc:
                raise ScopeError(f"invalid port in target: {target!r}") from exc
            if parsed_port is not None and parsed_port != url_port:
                raise ScopeError("target port and --port disagree")
            parsed_port = url_port
        elif rest:
            raise ScopeError(f"invalid target: {target!r}")
    else:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            address = None
        if address is not None:
            host = str(address)
        elif value.count(":") == 1:
            host_part, port_part = value.rsplit(":", 1)
            if not port_part.isdigit():
                raise ScopeError(f"invalid port in target: {target!r}")
            url_port = int(port_part)
            if parsed_port is not None and parsed_port != url_port:
                raise ScopeError("target port and --port disagree")
            parsed_port = url_port
            host = _normalise_host(host_part)
        else:
            host = _normalise_host(value)
    if parsed_port is not None and not 1 <= parsed_port <= 65535:
        raise ScopeError(f"invalid port: {parsed_port}")
    return ParsedTarget(host=host, port=parsed_port)


@dataclass(frozen=True)
class ScopeRule:
    raw: str
    kind: str
    host: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    port: int | None = None


def _rule_from_entry(entry: str) -> ScopeRule:
    value = entry.strip()
    if not value:
        raise ScopeError("scope entry must not be empty")
    if "/" in value and "://" not in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            # A hostname containing a slash is not a valid scope entry.
            raise ScopeError(f"invalid CIDR or hostname: {entry!r}") from None
        return ScopeRule(raw=entry, kind="network", host=str(network), network=network)
    # ``parse_target`` handles URLs, bare IPv6, bracketed IPv6 with a port,
    # and host:port entries.  A scope entry may carry a port; the matcher then
    # requires that exact port.
    parsed = parse_target(value)
    if parsed.host.startswith("*."):
        kind = "wildcard"
    else:
        try:
            ipaddress.ip_address(parsed.host)
        except ValueError:
            kind = "hostname"
        else:
            kind = "ip"
    return ScopeRule(raw=entry, kind=kind, host=parsed.host, port=parsed.port)


def _host_matches(rule: ScopeRule, host: str) -> bool:
    if rule.kind == "ip":
        try:
            return ipaddress.ip_address(host) == ipaddress.ip_address(rule.host)
        except ValueError:
            return False
    if rule.kind == "network":
        if rule.network is None:
            return False
        try:
            return ipaddress.ip_address(host) in rule.network
        except ValueError:
            return False
    if rule.kind == "hostname":
        return host == rule.host
    if rule.kind == "wildcard":
        suffix = rule.host[2:]
        return host != suffix and host.endswith(f".{suffix}")
    return False


def _rule_matches(rule: ScopeRule, target: ParsedTarget) -> bool:
    if not _host_matches(rule, target.host):
        return False
    return rule.port is None or rule.port == target.port


def _exclusion_matches(rule: ScopeRule, target: ParsedTarget) -> bool:
    """A port-specific exclusion also covers an ambiguous port-less target."""

    if not _host_matches(rule, target.host):
        return False
    return rule.port is None or target.port is None or rule.port == target.port


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    target: str
    port: int | None


class ScopeMatcher:
    """Evaluate targets against one engagement scope.

    Exclusions always win, an empty allow-list denies everything, and the
    optional port allow-list is applied after the host match.
    """

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._allowed = [_rule_from_entry(item) for item in scope.allowed]
        self._excluded = [_rule_from_entry(item) for item in scope.excluded]

    def check(self, target: str, port: int | None = None) -> ScopeDecision:
        parsed = parse_target(target, port=port)
        for rule in self._excluded:
            if _exclusion_matches(rule, parsed):
                return ScopeDecision(
                    allowed=False,
                    reason=f"excluded by rule {rule.raw!r}",
                    target=parsed.host,
                    port=parsed.port,
                )
        if not self._allowed:
            return ScopeDecision(
                allowed=False,
                reason="scope has no allowed targets",
                target=parsed.host,
                port=parsed.port,
            )
        if self.scope.allowed_ports and parsed.port is None:
            return ScopeDecision(
                allowed=False,
                reason="port is required when the scope defines an allowed port list",
                target=parsed.host,
                port=None,
            )
        match = next((rule for rule in self._allowed if _rule_matches(rule, parsed)), None)
        if match is None:
            return ScopeDecision(
                allowed=False,
                reason="target is not in the allowed scope",
                target=parsed.host,
                port=parsed.port,
            )
        if (
            self.scope.allowed_ports
            and parsed.port is not None
            and parsed.port not in self.scope.allowed_ports
        ):
            return ScopeDecision(
                allowed=False,
                reason=f"port {parsed.port} is not in the allowed port list",
                target=parsed.host,
                port=parsed.port,
            )
        return ScopeDecision(
            allowed=True,
            reason=f"matched allowed rule {match.raw!r}",
            target=parsed.host,
            port=parsed.port,
        )

    def assert_allowed(self, target: str, port: int | None = None) -> ScopeDecision:
        decision = self.check(target, port)
        if not decision.allowed:
            raise ScopeError(f"target {target!r} is out of scope: {decision.reason}")
        return decision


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

    ``_rule_from_entry`` stores the host **without** brackets, so re-emitting
    ``host:port`` for an IPv6 literal silently changes the meaning: ``::1:443``
    is a different address than ``[::1]`` on port 443.  Wildcard entries also
    need care, because a bare ``*.example.com`` carries no port and would widen
    a port-pinned entry to every port.

    The round-trip invariant is that ``_rule_from_entry(_format_host_port(r))``
    yields the same ``(kind, host, port)`` as ``r``.
    """

    if rule.kind == "ip":
        try:
            address = ipaddress.ip_address(rule.host)
        except ValueError:  # pragma: no cover - _rule_from_entry guarantees this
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
            rule = _rule_from_entry(entry)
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
    excluded, excluded_errors, excluded_warnings = _normalise_entries(
        "excluded", scope.excluded
    )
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
    excluded_rules = [_rule_from_entry(entry) for entry in excluded]
    for entry in allowed:
        rule = _rule_from_entry(entry)
        target = ParsedTarget(host=rule.host, port=rule.port)
        if any(_exclusion_matches(item, target) for item in excluded_rules):
            warnings.append(f"allowed: {entry!r} is unreachable: an exclusion wins")
    return ScopeValidation(
        errors=tuple(errors), warnings=tuple(warnings), normalised=normalised
    )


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
