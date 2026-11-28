"""Shared scope interpretation for the advisory matcher and the network policy.

ADR-0003 requires the network policy to be generated from the same scope data
the advisory matcher uses, so the two cannot drift.  The network layer can only
enforce *addresses*: a name cannot be resolved and pinned safely without a
resolver that the runner controls, so a name-based scope entry is reported as
unenforceable instead of being silently skipped.

The functions here are the single place that decides which scope entries are
enforceable at the network layer.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime

from haibox.errors import ScopeError
from haibox.models import Scope
from haibox.scope import window_problem

__all__ = [
    "AddressRule",
    "ScopeNetworkRules",
    "classify_entry",
    "network_rules",
]


@dataclass(frozen=True)
class AddressRule:
    """One enforceable scope entry.

    ``family`` is ``"ip"`` for IPv4 and ``"ip6"`` for IPv6.  ``value`` is an
    address or a CIDR.  ``port`` is set when the entry named one.
    """

    family: str
    value: str
    raw: str
    port: int | None = None

    @property
    def is_network(self) -> bool:
        return "/" in self.value


@dataclass(frozen=True)
class ScopeNetworkRules:
    """The network-enforceable view of a scope."""

    allowed: tuple[AddressRule, ...] = ()
    excluded: tuple[AddressRule, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    unenforceable: tuple[str, ...] = ()


_PORT_SUFFIX_RE = re.compile(r"^[0-9]+$")


def _split_host_port(entry: str) -> tuple[str, int | None]:
    """Split ``host:port`` for entries that carry an explicit port.

    The split is strict: anything that is not exactly one address or host name
    followed by ``:`` and a port in ``1..65535`` returns the entry *unsplit*.
    ``classify_entry`` then fails to parse it and refuses the entry, which is
    what keeps the network layer from being wider than ``ScopeMatcher``:

    - A CIDR carries no port of its own.  ``ScopeMatcher`` rejects
      ``10.0.0.0/8:443`` because it parses the whole entry as a network, so
      splitting the port here would make enforcement wider than the scope.
    - Trailing garbage after a bracketed host (``[::1]junk``), an empty or
      out-of-range port (``[10.0.0.1]:``, ``[10.0.0.1]:0``), and a
      non-numeric port (``[10.0.0.1]:abc``) are all rejected by the matcher.
      Silently ignoring the remainder would drop the garbage *and* the port,
      producing a rule that accepts every port — wider, and with no error at
      all.

    Digits are ASCII only, matching what the matcher accepts in practice.
    """

    value = entry.strip()
    if value.startswith("["):
        # Bracketed IPv6 with an optional port: [::1]:443
        closing = value.find("]")
        if closing == -1:
            return value, None
        host = value[1:closing]
        rest = value[closing + 1 :]
        if "/" in host:
            return value, None
        if not rest:
            return host, None
        if not rest.startswith(":"):
            return value, None
        port_text = rest[1:]
        if not _PORT_SUFFIX_RE.fullmatch(port_text):
            return value, None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return value, None
        return host, port
    if value.count(":") == 1:
        host, _, port_text = value.partition(":")
        if "/" in host:
            return value, None
        if _PORT_SUFFIX_RE.fullmatch(port_text):
            parsed = int(port_text)
            if 1 <= parsed <= 65535:
                return host, parsed
    return value, None


def classify_entry(entry: str) -> AddressRule | None:
    """Return the enforceable address rule for ``entry``, or ``None``.

    ``None`` means the entry names a host and cannot be enforced at the
    network layer.  URLs, bare hostnames, and wildcard names all fall into
    that category.
    """

    value = entry.strip()
    if not value:
        return None
    if "://" in value:
        # A URL: the matcher only uses its host part, and a name is not
        # enforceable at the network layer.
        return None
    host, port = _split_host_port(value)
    if "/" in host:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            return None
        family = "ip" if network.version == 4 else "ip6"
        return AddressRule(family=family, value=str(network), raw=value, port=port)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    family = "ip" if address.version == 4 else "ip6"
    return AddressRule(family=family, value=str(address), raw=value, port=port)


def network_rules(
    scope: Scope, *, reject_hostnames: bool = False, now: datetime | None = None
) -> ScopeNetworkRules:
    """Return the network-enforceable view of ``scope``.

    Parameters
    ----------
    scope:
        The engagement scope.
    reject_hostnames:
        When true, a scope that contains a name-based entry raises instead of
        reporting it as unenforceable.  Enforced external access uses this:
        silently ignoring a name would enforce less than the scope file says.
    now:
        The instant the window is evaluated at.  Injectable so a test does not
        depend on the wall clock.

    A closed authorisation window raises rather than returning an empty
    allow-list.  An empty result would look like a scope that authorises
    nothing, which is a different statement from "this engagement is no longer
    authorised", and a caller could reasonably treat the first as a normal
    fail-closed state and start a runner anyway.
    """

    problem = window_problem(scope, now)
    if problem is not None:
        raise ScopeError(problem)

    allowed: list[AddressRule] = []
    excluded: list[AddressRule] = []
    unenforceable: list[str] = []

    for entry in scope.allowed:
        rule = classify_entry(entry)
        if rule is None:
            unenforceable.append(entry)
        else:
            allowed.append(rule)
    for entry in scope.excluded:
        rule = classify_entry(entry)
        if rule is None:
            unenforceable.append(entry)
        else:
            excluded.append(rule)

    if unenforceable and reject_hostnames:
        names = ", ".join(repr(name) for name in sorted(set(unenforceable)))
        raise ScopeError(
            "the scope contains entries that cannot be enforced at the network "
            f"layer: {names}. A host name is resolved at scan time, so the "
            "runner could reach whatever address it resolves to. Resolve the "
            "names to addresses and pin them in the scope file, or use the "
            "isolated profile where the scope stays advisory."
        )

    return ScopeNetworkRules(
        allowed=tuple(allowed),
        excluded=tuple(excluded),
        allowed_ports=tuple(scope.allowed_ports),
        unenforceable=tuple(sorted(set(unenforceable))),
    )
