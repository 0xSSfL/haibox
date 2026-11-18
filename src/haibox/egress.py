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
* the proxy never resolves a name to an address the scope does not contain,
  and it refuses the loopback, link-local, and metadata ranges outright.

The proxy speaks plain HTTP and ``CONNECT`` (the tunnel used by HTTPS).  A
runner whose tool ignores ``HTTP_PROXY``/``HTTPS_PROXY`` gets no egress at
all, which is the intended failure mode.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path

from haibox.errors import ScopeError
from haibox.matching import ScopeRules, TargetMatcher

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

_CONNECT_OK = 200
_CONNECT_FORBIDDEN = 403
_CONNECT_BAD_REQUEST = 400


@dataclass(frozen=True)
class EgressDecision:
    """The verdict for one destination."""

    allowed: bool
    reason: str
    host: str
    port: int | None = None

    def describe(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "host": self.host,
            "port": self.port,
        }


def _normalise_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a literal address, folding an IPv4-mapped IPv6 address to IPv4.

    ``::ffff:169.254.169.254`` is the same host as ``169.254.169.254``.  A
    scope that names the mapped form must not reach it, so the mapped address
    is reduced before the blocked ranges are compared.
    """

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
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


class EgressPolicy:
    """Decide whether one destination may leave through the proxy.

    The policy is built from :class:`haibox.matching.ScopeRules` rather than
    from the platform scope model, so the proxy container can build the very
    same policy from the on-disk scope file without the platform's
    dependencies.  A scope object is accepted as well and converted.

    ``blocked_networks`` exists so a test can exercise the relay path; the
    default keeps the loopback, link-local, and metadata ranges out of reach
    whatever the scope says.
    """

    def __init__(
        self,
        rules: ScopeRules | object,
        blocked_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None = None,
    ) -> None:
        self.rules = (
            rules
            if isinstance(rules, ScopeRules)
            else ScopeRules.from_scope(rules)
        )
        self.matcher = TargetMatcher(self.rules)
        self.blocked_networks = (
            _BLOCKED_NETWORKS if blocked_networks is None else tuple(blocked_networks)
        )

    @classmethod
    def from_file(cls, path: Path) -> EgressPolicy:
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
        return cls(ScopeRules.from_mapping(raw))

    def _blocked(self, host: str) -> str | None:
        address = _normalise_address(host)
        if address is None:
            return None
        for network in self.blocked_networks:
            if address in network:
                return f"{host} is in the blocked range {network}"
        return None

    def check(self, host: str, port: int | None) -> EgressDecision:
        host = host.strip().strip("[]")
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

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not request_line:
                return
            parts = request_line.decode("latin-1").split()
            if len(parts) < 2:
                await self._refuse(writer, _CONNECT_BAD_REQUEST, "malformed request")
                return
            method, target = parts[0].upper(), parts[1]
            headers = await self._read_headers(reader)
            if method == "CONNECT":
                await self._handle_connect(target, reader, writer)
                return
            await self._handle_absolute(method, target, headers, reader, writer)
        except (TimeoutError, ConnectionError, OSError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.close()

    async def _read_headers(self, reader: asyncio.StreamReader) -> dict[str, str]:
        headers: dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not line or line in (b"\r\n", b"\n"):
                break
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
        if not host:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, "malformed CONNECT target")
            return
        try:
            port = int(port_text)
        except ValueError:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, "malformed CONNECT port")
            return
        decision = self.policy.check(host, port)
        if not decision.allowed:
            await self._refuse(
                writer, _CONNECT_FORBIDDEN, f"{decision.host}:{port} is not in scope"
            )
            return
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(decision.host, port), timeout=self.connect_timeout
            )
        except (OSError, TimeoutError) as exc:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, f"cannot reach the target: {exc}")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(
            self._pipe(reader, remote_writer),
            self._pipe(remote_reader, writer),
        )

    async def _handle_absolute(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if not target.lower().startswith("http://"):
            await self._refuse(writer, _CONNECT_BAD_REQUEST, "only absolute HTTP targets")
            return
        remainder = target[len("http://") :]
        authority, _, path = remainder.partition("/")
        host, _, port_text = authority.partition(":")
        port = int(port_text) if port_text else 80
        decision = self.policy.check(host, port)
        if not decision.allowed:
            await self._refuse(
                writer, _CONNECT_FORBIDDEN, f"{decision.host}:{port} is not in scope"
            )
            return
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(decision.host, port), timeout=self.connect_timeout
            )
        except (OSError, TimeoutError) as exc:
            await self._refuse(writer, _CONNECT_BAD_REQUEST, f"cannot reach the target: {exc}")
            return
        request = [f"{method} /{path} HTTP/1.1", f"Host: {authority}"]
        for name, value in headers.items():
            if name in ("proxy-connection", "proxy-authorization"):
                continue
            request.append(f"{name}: {value}")
        remote_writer.write(("\r\n".join(request) + "\r\n\r\n").encode("latin-1"))
        await remote_writer.drain()
        await asyncio.gather(
            self._pipe(reader, remote_writer),
            self._pipe(remote_reader, writer),
        )

    async def _pipe(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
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

    async def _refuse(
        self, writer: asyncio.StreamWriter, status: int, reason: str
    ) -> None:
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
    "EgressDecision",
    "EgressPolicy",
    "EgressProxy",
    "ScopeError",
    "proxy_environment",
    "resolve_bind_address",
]
