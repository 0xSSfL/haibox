"""The scope-enforcing egress proxy for the `scoped` profile.

ADR-0012 proved that a container can never be the IPAM gateway of a Docker
bridge, and that an ``--internal`` engagement network leaves the runner
without a default route.  The consequence is that a scoped runner cannot reach
an authorised external target either: the packet never leaves the bridge, so
no rule on the host can redirect it.

What still works is a *userspace* proxy that the runner can reach on the
engagement segment: the runner addresses the proxy directly, the proxy
decides per connection whether the destination is inside the authorised
scope, and only then opens a connection on its own egress interface.  The
runner keeps no route, no capability, and no listener; the proxy denies
everything the scope does not authorise, which includes the host services and
the metadata address.

The proxy is fail-closed:

* an empty scope allows nothing;
* an exclusion always wins over an allow-list entry;
* a destination the scope does not authorise is refused before a socket is
  opened;
* a hostname is resolved once, every resolved address is validated, and the
  connection is pinned to a validated address, so a second lookup cannot
  change the decision (DNS rebinding);
* the loopback, link-local, and metadata ranges are refused outright;
* a private or reserved address is reachable only when the scope names that
  address or network explicitly, so an authorised hostname whose DNS answer
  points at host infrastructure does not become a way into it;
* the host gateway of the egress segment is refused even when a scope entry
  names it.

The proxy speaks plain HTTP and ``CONNECT`` (the tunnel used by HTTPS).  A
runner whose tool ignores ``HTTP_PROXY``/``HTTPS_PROXY`` gets no egress at
all, which is the intended failure mode.

OWASP's SSRF-prevention guidance is the reference for the resolution rules:
validate the resolved address, never trust the hostname alone, and pin the
connection to the validated address.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from haibox.errors import ScopeError
from haibox.matching import ScopeRules, TargetMatcher, strip_brackets

#: Ranges a runner must never reach, whatever the scope says.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "ff00::/8",
    )
)

#: A resolved address in one of these ranges needs an explicit scope entry.
#: Reaching host infrastructure through an authorised hostname is otherwise a
#: trivial bypass of the engagement scope.
_PRIVATE_ADDRESS_REQUIRES_RULE = True

_CONNECT_OK = 200
_CONNECT_FORBIDDEN = 403
_CONNECT_BAD_REQUEST = 400

#: Bounds for one request head, so a runner cannot exhaust the proxy.
_MAX_REQUEST_LINE = 8 * 1024
_MAX_HEADER_COUNT = 100
_MAX_HEADER_BYTES = 32 * 1024

AddressResolver = Callable[[str, int], Sequence[str]]


@dataclass(frozen=True)
class EgressDecision:
    """The verdict for one destination."""

    allowed: bool
    reason: str
    host: str
    port: int | None = None
    addresses: tuple[str, ...] = ()

    def describe(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "host": self.host,
            "port": self.port,
            "addresses": list(self.addresses),
        }


def _normalise_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a literal address, folding an IPv4-mapped IPv6 address to IPv4.

    ``::ffff:169.254.169.254`` is the same host as ``169.254.169.254``.  A
    scope that names the mapped form must not reach it, so the mapped address
    is reduced before the blocked ranges are compared.
    """

    try:
        address = ipaddress.ip_address(strip_brackets(host))
    except (ScopeError, ValueError):
        return None
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None:
            return mapped
    return address


def _is_blocked_address(host: str) -> str | None:
    """Return the reason a literal address is never reachable, if any."""

    address = _normalise_address(host)
    if address is None:
        return None
    for network in _BLOCKED_NETWORKS:
        if address in network:
            return f"{host} is in the blocked range {network}"
    return None


def _address_needs_explicit_rule(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether the resolved address must be named by the scope itself.

    A hostname entry authorises the public addresses that name resolves to.
    It does not authorise private, reserved, or otherwise non-global space:
    a DNS answer that points at the host, at the operator's LAN, or at a
    cloud metadata service must be matched by an explicit scope entry.
    """

    return (
        not address.is_global
        or address.is_private
        or address.is_reserved
        or address.is_link_local
        or address.is_loopback
        or address.is_multicast
        or address.is_unspecified
    )


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` to every address the platform can connect to."""

    results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for family, _, _, _, sockaddr in results:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        address = str(sockaddr[0])
        # A link-local address carries a zone (``fe80::1%eth0``); the kernel
        # rejects the zoned spelling in ``ipaddress`` but the address itself
        # is what the blocked-range check needs.
        address = address.split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def gateway_addresses(
    route_file: str | Path = "/proc/net/route",
    route6_file: str | Path = "/proc/net/ipv6_route",
) -> list[str]:
    """The default gateways of the proxy's own network namespace.

    The proxy container has a default route only through the egress segment,
    so the default gateway is the Docker host.  It is host infrastructure and
    is refused even when a scope entry names it, which keeps an authorised
    hostname from turning into a way to reach host services.
    """

    addresses: list[str] = []
    try:
        rows = Path(route_file).read_text(encoding="utf-8").splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        rows = []
    for row in rows:
        fields = row.split()
        if len(fields) < 8:
            continue
        destination, gateway, flags = fields[1], fields[2], fields[3]
        try:
            flag_bits = int(flags, 16)
        except ValueError:
            continue
        if destination != "00000000" or not flag_bits & 0x2:
            continue
        try:
            packed = bytes.fromhex(gateway)
        except ValueError:
            continue
        if len(packed) != 4:
            continue
        address = str(ipaddress.IPv4Address(packed[::-1]))
        if address not in addresses:
            addresses.append(address)

    try:
        rows6 = Path(route6_file).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        rows6 = []
    for row in rows6:
        fields = row.split()
        if len(fields) < 10:
            continue
        destination, prefix, gateway = fields[0], fields[1], fields[4]
        if destination.strip("0") or prefix.strip("0"):
            continue
        try:
            packed = bytes.fromhex(gateway)
        except ValueError:
            continue
        if len(packed) != 16 or not any(packed):
            continue
        address = str(ipaddress.IPv6Address(packed))
        if address not in addresses:
            addresses.append(address)
    return addresses


def blocked_networks_for_container(
    extra: Sequence[str] = (),
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The blocked ranges the proxy enforces, plus host gateways.

    The extra addresses are the default gateways of the proxy's own network
    namespace (the Docker host).  They are blocked as single-host networks so
    a scope entry cannot turn the proxy into a path to host services.
    """

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = list(_BLOCKED_NETWORKS)
    for item in extra:
        address = _normalise_address(item)
        if address is None:
            continue
        networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=False))
    return tuple(networks)


class EgressPolicy:
    """Decide whether one destination may leave through the proxy.

    The policy is built from :class:`haibox.matching.ScopeRules` rather than
    from the platform scope model, so the proxy container can build the very
    same policy from the on-disk scope file without the platform's
    dependencies.  A scope object is accepted as well and converted.

    ``blocked_networks`` exists so a test can exercise the relay path; the
    default keeps the loopback, link-local, and metadata ranges out of reach
    whatever the scope says.  ``resolver`` is injected the same way so the
    resolution rules are testable without real DNS.
    """

    def __init__(
        self,
        rules: ScopeRules | object,
        blocked_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None = None,
        *,
        resolver: AddressResolver | None = None,
    ) -> None:
        self.rules = rules if isinstance(rules, ScopeRules) else ScopeRules.from_scope(rules)
        self.matcher = TargetMatcher(self.rules)
        self.blocked_networks = (
            _BLOCKED_NETWORKS if blocked_networks is None else tuple(blocked_networks)
        )
        self.resolver = resolver or default_resolver

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        blocked_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None = None,
        resolver: AddressResolver | None = None,
    ) -> EgressPolicy:
        """Build the policy from the on-disk scope file.

        The file is read without the platform's scope model, so this is the
        path the proxy container uses.
        """

        if path.is_symlink():
            raise ScopeError(f"scope file must not be a symbolic link: {path}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ScopeError(f"cannot read scope file {path}: {exc}") from exc
        return cls(
            ScopeRules.from_mapping(raw),
            blocked_networks=blocked_networks,
            resolver=resolver,
        )

    def _blocked(self, host: str) -> str | None:
        address = _normalise_address(host)
        if address is None:
            return None
        for network in self.blocked_networks:
            if address in network:
                return f"{host} is in the blocked range {network}"
        return None

    def _address_denial(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        port: int | None,
    ) -> str | None:
        """The reason a resolved address may not be connected to, if any."""

        for network in self.blocked_networks:
            if address in network:
                return f"{address} is in the blocked range {network}"
        exclusion = self.matcher.exclusion(str(address), port)
        if exclusion is not None:
            return exclusion.reason
        if _PRIVATE_ADDRESS_REQUIRES_RULE and _address_needs_explicit_rule(address):
            decision = self.matcher.check(str(address), port)
            if not decision.allowed:
                return (
                    f"{address} is a private or reserved address that the scope does "
                    "not authorise explicitly"
                )
        return None

    def check(self, host: str, port: int | None) -> EgressDecision:
        """Authorise the *requested* target, without resolving it."""

        try:
            host = strip_brackets(host)
        except ScopeError as exc:
            # An unbalanced bracket is a malformed destination, not a scope
            # decision: refuse it rather than repairing it into another host.
            return EgressDecision(False, str(exc), host, port)
        if not host:
            return EgressDecision(False, "no destination", host, port)
        if port is not None and not 1 <= port <= 65535:
            return EgressDecision(False, "invalid port", host, port)
        blocked = self._blocked(host)
        if blocked is not None:
            return EgressDecision(False, blocked, host, port)
        decision = self.matcher.check(host, port)
        return EgressDecision(
            allowed=decision.allowed,
            reason=decision.reason,
            host=decision.target,
            port=decision.port,
        )

    def resolve(self, host: str, port: int | None) -> EgressDecision:
        """Authorise the target and every address it resolves to.

        The returned ``addresses`` are the validated, pinned addresses the
        caller must connect to.  The hostname is never handed to
        ``open_connection`` again, so a second lookup cannot move the
        connection out of the validated set.
        """

        decision = self.check(host, port)
        if not decision.allowed:
            return decision
        if port is None:
            return EgressDecision(False, "a port is required", decision.host, None)
        literal = _normalise_address(decision.host)
        if literal is not None:
            denial = self._address_denial(literal, port)
            if denial is not None:
                return EgressDecision(False, denial, decision.host, port)
            return replace(decision, addresses=(str(literal),))

        try:
            answers = self.resolver(decision.host, port)
        except OSError as exc:
            return EgressDecision(
                False,
                f"cannot resolve {decision.host}: {exc}",
                decision.host,
                port,
            )
        addresses: list[str] = []
        for answer in answers:
            address = _normalise_address(str(answer).split("%", 1)[0])
            if address is None:
                return EgressDecision(
                    False,
                    f"the resolver returned a non-address for {decision.host}",
                    decision.host,
                    port,
                )
            denial = self._address_denial(address, port)
            if denial is not None:
                return EgressDecision(False, denial, decision.host, port)
            text = str(address)
            if text not in addresses:
                addresses.append(text)
        if not addresses:
            return EgressDecision(
                False,
                f"{decision.host} resolved to no address",
                decision.host,
                port,
            )
        return replace(decision, addresses=tuple(addresses))


class _BadRequestError(Exception):
    """A malformed or oversized request head."""


def _split_authority(authority: str) -> tuple[str, int] | None:
    """Split an HTTP authority into a host and a port.

    Handles ``host``, ``host:port``, ``[v6]``, and ``[v6]:port``.  Userinfo
    is refused: a proxy has no business forwarding credentials embedded in
    the request target.
    """

    if "@" in authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None
        host = authority[1:end]
        rest = authority[end + 1 :]
        if not rest:
            return host, 80
        if not rest.startswith(":"):
            return None
        port_text = rest[1:]
    else:
        host, sep, port_text = authority.partition(":")
        if not sep:
            return host, 80
        if ":" in port_text:
            # An unbracketed IPv6 literal is not a valid authority.
            return None
    if not host or not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


class EgressProxy:
    """A small HTTP/1.1 proxy that only forwards authorised destinations."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        host: str = "0.0.0.0",  # noqa: S104 - the container has one interface
        port: int = 3129,
        connect_timeout: float = 10.0,
    ) -> None:
        self.policy = policy
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    # ----------------------------------------------------------------- server

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                request_line = await asyncio.wait_for(reader.readline(), timeout=30)
            except ValueError as exc:
                raise _BadRequestError("request line is too long") from exc
            if not request_line:
                return
            if len(request_line) > _MAX_REQUEST_LINE:
                raise _BadRequestError("request line is too long")
            parts = request_line.decode("latin-1").split()
            if len(parts) < 2:
                raise _BadRequestError("malformed request")
            method, target = parts[0].upper(), parts[1]
            headers = await self._read_headers(reader)
            if method == "CONNECT":
                await self._handle_connect(target, reader, writer)
                return
            await self._handle_absolute(method, target, headers, reader, writer)
        except _BadRequestError as exc:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, str(exc))
        except ScopeError as exc:
            # The matcher refuses a target it cannot parse; that is a bad
            # request, not a proxy crash, and the client has to see it.
            with contextlib.suppress(ConnectionError, OSError):
                await self._refuse(writer, _CONNECT_BAD_REQUEST, str(exc))
        except (TimeoutError, ConnectionError, OSError):
            pass
        except (UnicodeDecodeError, ValueError):
            with contextlib.suppress(ConnectionError, OSError):
                await self._refuse(writer, _CONNECT_BAD_REQUEST, "malformed request")
        finally:
            with contextlib.suppress(OSError):
                writer.close()

    async def _read_headers(self, reader: asyncio.StreamReader) -> dict[str, str]:
        headers: dict[str, str] = {}
        total = 0
        count = 0
        while True:
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=30)
            except ValueError as exc:
                raise _BadRequestError("request header line is too long") from exc
            if not line or line in (b"\r\n", b"\n"):
                break
            total += len(line)
            count += 1
            if total > _MAX_HEADER_BYTES or count > _MAX_HEADER_COUNT:
                raise _BadRequestError("request headers are too large")
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.strip().lower()] = value.strip()
        return headers

    async def _handle_connect(
        self,
        target: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        host, _, port_text = target.rpartition(":")
        if not host or not port_text.isdigit():
            raise _BadRequestError("malformed CONNECT target")
        if ":" in host and not host.startswith("["):
            # An unbracketed IPv6 literal would be silently truncated here.
            raise _BadRequestError("malformed CONNECT target")
        try:
            host = strip_brackets(host)
        except ScopeError as exc:
            # ``strip("[]")`` would have repaired a stray bracket into a
            # different host; a malformed target is a bad request, not a policy
            # decision, so it never reaches the resolver.
            raise _BadRequestError("malformed CONNECT target") from exc
        port = int(port_text)
        decision = self.policy.resolve(host, port)
        if not decision.allowed:
            await self._refuse(
                writer, _CONNECT_FORBIDDEN, f"{decision.host}:{port} is not in scope"
            )
            return
        try:
            remote_reader, remote_writer = await self._connect(decision, port)
        except (OSError, TimeoutError) as exc:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, f"cannot reach the target: {exc}")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(
            self._pipe(reader, remote_writer),
            self._pipe(remote_reader, writer),
        )

    async def _connect(
        self, decision: EgressDecision, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect to a validated address, never to the hostname again."""

        last_error: BaseException | None = None
        for address in decision.addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(address, port, family=family),
                    timeout=self.connect_timeout,
                )
            except (OSError, TimeoutError) as exc:
                last_error = exc
        raise OSError(f"no validated address accepted the connection: {last_error}")

    async def _handle_absolute(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if not target.lower().startswith("http://"):
            raise _BadRequestError("only absolute HTTP targets")
        remainder = target[len("http://") :]
        authority, _, path = remainder.partition("/")
        parsed = _split_authority(authority)
        if parsed is None:
            raise _BadRequestError("malformed request authority")
        host, port = parsed
        decision = self.policy.resolve(host, port)
        if not decision.allowed:
            await self._refuse(
                writer, _CONNECT_FORBIDDEN, f"{decision.host}:{port} is not in scope"
            )
            return
        try:
            remote_reader, remote_writer = await self._connect(decision, port)
        except (OSError, TimeoutError) as exc:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, f"cannot reach the target: {exc}")
            return
        request = [f"{method} /{path} HTTP/1.1", f"Host: {authority}"]
        for name, value in headers.items():
            if name in (
                "host",
                "proxy-connection",
                "proxy-authorization",
                "connection",
            ):
                continue
            request.append(f"{name}: {value}")
        remote_writer.write(("\r\n".join(request) + "\r\n\r\n").encode("latin-1"))
        await remote_writer.drain()
        await asyncio.gather(
            self._pipe(reader, remote_writer),
            self._pipe(remote_reader, writer),
        )

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.close()

    async def _refuse(self, writer: asyncio.StreamWriter, status: int, reason: str) -> None:
        # The reason can carry text from a resolver or a socket error, so a
        # newline in it must not become a second header.
        reason = " ".join(str(reason).splitlines())
        body = reason.encode("utf-8", errors="replace")
        writer.write(
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Content-Type: text/plain\r\n"
            "Connection: close\r\n\r\n".encode("latin-1")
            + body
        )
        with contextlib.suppress(ConnectionError, OSError):
            await writer.drain()


def proxy_environment(host: str, port: int) -> dict[str, str]:
    """The environment that points a runner at the egress proxy."""

    url = f"http://{host}:{port}"
    return {
        "HTTP_PROXY": url,
        "HTTPS_PROXY": url,
        "http_proxy": url,
        "https_proxy": url,
        "ALL_PROXY": "",
        "all_proxy": "",
        "NO_PROXY": "",
        "no_proxy": "",
    }


def resolve_bind_address() -> str:
    """The address the proxy binds to inside its container."""

    return os.environ.get("HAIBOX_EGRESS_BIND", "0.0.0.0")  # noqa: S104


__all__ = [
    "AddressResolver",
    "blocked_networks_for_container",
    "EgressDecision",
    "EgressPolicy",
    "EgressProxy",
    "ScopeError",
    "default_resolver",
    "gateway_addresses",
    "proxy_environment",
    "resolve_bind_address",
]
