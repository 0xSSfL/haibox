"""Scope target matching, without any platform dependency.

The matcher is the one place that decides whether a destination is inside an
engagement scope.  It lives in its own module, free of pydantic and of the
CLI, so the egress proxy container can enforce the very same rules from the
very same code: the proxy image ships no copy of this logic, it imports it.

``haibox.scope`` keeps the platform-facing API on top of this module.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

from haibox.errors import ScopeError


def strip_brackets(host: str) -> str:
    """Remove a matched ``[...]`` pair, and refuse an unbalanced one.

    ``str.strip("[]")`` deletes *any* number of bracket characters from either
    end, which silently repairs a typo into a different destination: the
    port-pinned IPv6 entry ``[2001:db8::1:443`` (a missing ``]``) became
    ``2001:db8::1:443`` — another address, allowed on every port — while
    ``classify_entry`` refused the same entry, so the advisory matcher and the
    network layer disagreed and the scope file recorded something the operator
    never wrote.  A bracket that survives the matched-pair handling is a typo,
    so it is refused rather than repaired.
    """

    value = host.strip()
    if not value:
        raise ScopeError("empty host")
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1]
        if "[" in inner or "]" in inner:
            raise ScopeError(f"unbalanced bracket in host: {host!r}")
        return inner
    if "[" in value or "]" in value:
        raise ScopeError(f"unbalanced bracket in host: {host!r}")
    return value


def normalise_host(host: str) -> str:
    value = strip_brackets(host).rstrip(".").lower()
    if not value:
        raise ScopeError("empty host")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        # ``::ffff:192.0.2.10`` and ``192.0.2.10`` are the same destination.
        # Folding the mapped form keeps a scope rule and a resolved address
        # comparable, and stops the mapped form from slipping past a rule.
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(address)
    if "*" in value and not value.startswith("*."):
        raise ScopeError(f"unsupported wildcard host: {host!r}")
    if value.startswith("*."):
        suffix = value[2:]
        if not suffix or "*" in suffix:
            raise ScopeError(f"invalid wildcard host: {host!r}")
        return f"*.{normalise_host(suffix)}"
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
        host = normalise_host(parts.hostname)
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
        host = normalise_host(host_part[1:])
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
            host = normalise_host(host_part)
        else:
            host = normalise_host(value)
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


def rule_from_entry(entry: str) -> ScopeRule:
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


def exclusion_matches(rule: ScopeRule, target: ParsedTarget) -> bool:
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


def _parse_timestamp(value: object, field: str) -> datetime | None:
    """Parse one scope-file timestamp, refusing a naive or malformed value.

    The platform model refuses a naive timestamp because an authorisation
    window that two readers interpret as different instants is not a window.
    The proxy reads the same file without the model, so it enforces the same
    rule rather than silently treating a naive value as UTC.
    """

    if value is None:
        return None
    if not isinstance(value, str):
        raise ScopeError(f"scope file {field} must be an ISO-8601 string")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeError(f"scope file {field} is not a valid timestamp: {value!r}") from exc
    if moment.tzinfo is None:
        raise ScopeError(f"scope file {field} must carry a UTC offset: {value!r}")
    return moment


def _window_problem(
    *,
    not_before: datetime | None,
    expires: datetime | None,
    now: datetime | None = None,
) -> str | None:
    """Return the reason a closed window denies, or ``None`` when it is open."""

    if not_before is None and expires is None:
        return None
    moment = now or datetime.now(UTC)
    if not_before is not None and moment < not_before:
        return f"scope authorisation does not start until {not_before.isoformat()}"
    if expires is not None and moment > expires:
        return f"scope authorisation expired at {expires.isoformat()}"
    return None


def _window_problem_from_mapping(data: dict, now: datetime | None = None) -> str | None:
    """Evaluate the authorisation window from raw scope-file JSON.

    Returns the reason a closed window denies, or ``None`` when it is open.
    A scope without a window returns ``None``, so files written before the
    lifecycle existed keep matching exactly as they did.
    """

    return _window_problem(
        not_before=_parse_timestamp(data.get("not_before"), "not_before"),
        expires=_parse_timestamp(data.get("expires"), "expires"),
        now=now,
    )


@dataclass(frozen=True)
class ScopeRules:
    """The compiled inputs of the matcher.

    The fields mirror :class:`haibox.models.Scope`, but the type is plain
    data so a container without pydantic can build it from the on-disk
    scope file.

    ``window_problem`` carries the authorisation window as a *reason string*,
    not as datetimes: the matcher runs inside the egress proxy container, which
    deliberately imports no part of the platform, and a reason is all the
    decision needs.  ``None`` means the window is open.  A scope without a
    window leaves it ``None``, so existing scope files match as before.
    """

    allowed: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    window_problem: str | None = None

    @classmethod
    def from_scope(cls, scope: object, *, now: datetime | None = None) -> ScopeRules:
        """Build the rules from any object with the scope fields.

        An explicit ``window_problem`` on the object wins, which lets a caller
        that already evaluated the window pass the reason through.  Otherwise
        the window fields on the model are evaluated here, so a path that
        builds rules straight from a `Scope` cannot silently bypass the check.
        """

        explicit = getattr(scope, "window_problem", None)
        if explicit is None:
            not_before = getattr(scope, "not_before", None)
            expires = getattr(scope, "expires", None)
            if not_before is not None or expires is not None:
                explicit = _window_problem(
                    not_before=not_before,
                    expires=expires,
                    now=now,
                )
        return cls(
            allowed=tuple(getattr(scope, "allowed", ()) or ()),
            excluded=tuple(getattr(scope, "excluded", ()) or ()),
            allowed_ports=tuple(getattr(scope, "allowed_ports", ()) or ()),
            window_problem=explicit,
        )

    @classmethod
    def from_mapping(cls, data: object, *, now: datetime | None = None) -> ScopeRules:
        """Build the rules from the on-disk scope JSON.

        The file is written by HAIBOX itself, so the shape is known; anything
        unexpected is refused instead of silently widening the scope.

        The authorisation window is evaluated here, without pydantic, because
        the egress proxy reads the same file and must reach the same verdict: a
        proxy that ignored the window would keep forwarding traffic for an
        engagement the platform had already refused to start.
        """

        if not isinstance(data, dict):
            raise ScopeError("scope file must contain a JSON object")
        allowed = data.get("allowed", [])
        excluded = data.get("excluded", [])
        allowed_ports = data.get("allowed_ports", [])
        if not isinstance(allowed, list) or not isinstance(excluded, list):
            raise ScopeError("scope file entries must be lists")
        if not isinstance(allowed_ports, list):
            raise ScopeError("scope file allowed_ports must be a list")
        ports: list[int] = []
        for port in allowed_ports:
            if not isinstance(port, int) or isinstance(port, bool):
                raise ScopeError("scope file allowed_ports must contain integers")
            if not 1 <= port <= 65535:
                raise ScopeError(f"invalid port in scope file: {port}")
            ports.append(port)
        return cls(
            allowed=tuple(str(item) for item in allowed),
            excluded=tuple(str(item) for item in excluded),
            allowed_ports=tuple(ports),
            window_problem=_window_problem_from_mapping(data, now),
        )


class TargetMatcher:
    """Evaluate targets against one set of scope rules.

    Exclusions always win, an empty allow-list denies everything, and the
    optional port allow-list is applied after the host match.
    """

    def __init__(self, rules: ScopeRules) -> None:
        self.rules = rules
        self._allowed = [rule_from_entry(item) for item in rules.allowed]
        self._excluded = [rule_from_entry(item) for item in rules.excluded]

    def exclusion(self, target: str, port: int | None = None) -> ScopeDecision | None:
        """Return the exclusion that covers ``target``, if one does.

        Resolved addresses are checked against the exclusions so a hostname
        cannot become a way to reach a network the scope explicitly removed.
        """

        parsed = parse_target(target, port=port)
        for rule in self._excluded:
            if exclusion_matches(rule, parsed):
                return ScopeDecision(
                    allowed=False,
                    reason=f"excluded by rule {rule.raw!r}",
                    target=parsed.host,
                    port=parsed.port,
                )
        return None

    def check(self, target: str, port: int | None = None) -> ScopeDecision:
        parsed = parse_target(target, port=port)
        if self.rules.window_problem is not None:
            # A closed authorisation window denies everything, exactly as an
            # empty allow-list does.  It is checked before the exclusions so the
            # reason names the real cause: reporting "excluded by rule X" for a
            # target that is denied because the engagement expired would be a
            # misleading answer to a script asking why it was refused.
            return ScopeDecision(
                allowed=False,
                reason=self.rules.window_problem,
                target=parsed.host,
                port=parsed.port,
            )
        exclusion = self.exclusion(target, port=port)
        if exclusion is not None:
            return exclusion
        if not self._allowed:
            return ScopeDecision(
                allowed=False,
                reason="scope has no allowed targets",
                target=parsed.host,
                port=parsed.port,
            )
        if self.rules.allowed_ports and parsed.port is None:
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
            self.rules.allowed_ports
            and parsed.port is not None
            and parsed.port not in self.rules.allowed_ports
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


__all__ = [
    "ParsedTarget",
    "ScopeDecision",
    "ScopeRule",
    "ScopeRules",
    "TargetMatcher",
    "exclusion_matches",
    "normalise_host",
    "parse_target",
    "rule_from_entry",
    "strip_brackets",
]
