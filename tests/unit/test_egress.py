"""The scope-enforcing egress proxy."""

from __future__ import annotations

import asyncio

import pytest

from haibox.egress import EgressPolicy, EgressProxy, proxy_environment
from haibox.models import Scope


def _policy(allowed: list[str], ports: list[int] | None = None) -> EgressPolicy:
    return EgressPolicy(Scope(allowed=allowed, allowed_ports=ports or []))


@pytest.mark.parametrize(
    ("host", "port", "allowed", "expected"),
    [
        ("192.0.2.10", 443, ["192.0.2.10"], True),
        ("192.0.2.11", 443, ["192.0.2.10"], False),
        ("192.0.2.11", 443, ["192.0.2.10", "192.0.2.11"], True),
        ("127.0.0.1", 443, ["127.0.0.1"], False),
        ("169.254.169.254", 80, ["169.254.169.254"], False),
        ("10.0.0.1", 443, [], False),
    ],
)
def test_the_policy_only_allows_the_scope(
    host: str, port: int, allowed: list[str], expected: bool
) -> None:
    policy = _policy(allowed, [443] if expected and port == 443 else [])
    decision = policy.check(host, port)
    assert decision.allowed is expected


def test_an_exclusion_wins_over_the_allow_list() -> None:
    policy = _policy(["192.0.2.0/24"], [])
    assert policy.check("192.0.2.10", 443).allowed is True
    excluded = EgressPolicy(
        Scope(allowed=["192.0.2.0/24"], excluded=["192.0.2.10"], allowed_ports=[443])
    )
    assert excluded.check("192.0.2.10", 443).allowed is False


def test_the_loopback_and_metadata_ranges_are_never_reachable() -> None:
    policy = _policy(["127.0.0.1", "169.254.169.254", "::1"], [])
    for host in ("127.0.0.1", "169.254.169.254", "::1"):
        decision = policy.check(host, 443)
        assert decision.allowed is False
        assert "blocked range" in decision.reason


def test_the_proxy_environment_points_at_the_proxy() -> None:
    environment = proxy_environment("10.0.0.2", 3129)
    assert environment["HTTP_PROXY"] == "http://10.0.0.2:3129"
    assert environment["HTTPS_PROXY"] == "http://10.0.0.2:3129"
    assert environment["NO_PROXY"] == ""


def test_the_proxy_refuses_an_unauthorised_destination() -> None:
    asyncio.run(_proxy_refuses_an_unauthorised_destination())


async def _proxy_refuses_an_unauthorised_destination() -> None:
    proxy = EgressProxy(_policy(["192.0.2.10"], [443]), host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT 198.51.100.7:443 HTTP/1.1\r\nHost: 198.51.100.7:443\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 403")
        writer.close()
    finally:
        await proxy.stop()


def test_the_proxy_refuses_a_target_that_is_out_of_scope() -> None:
    asyncio.run(_proxy_refuses_a_target_that_is_out_of_scope())


async def _proxy_refuses_a_target_that_is_out_of_scope() -> None:
    proxy = EgressProxy(_policy(["192.0.2.10"], [443]), host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://198.51.100.7/ HTTP/1.1\r\nHost: 198.51.100.7\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 403")
        writer.close()
    finally:
        await proxy.stop()


def test_the_proxy_relays_an_authorised_destination() -> None:
    asyncio.run(_proxy_relays_an_authorised_destination())


async def _proxy_relays_an_authorised_destination() -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"echo:" + data)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    target_port = server.sockets[0].getsockname()[1]
    policy = EgressPolicy(
        Scope(allowed=["127.0.0.1"], allowed_ports=[target_port]), blocked_networks=()
    )
    proxy = EgressProxy(policy, host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    proxy_port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        request = (
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 200")
        # Consume the rest of the CONNECT response headers.
        while True:
            header = await asyncio.wait_for(reader.readline(), timeout=5)
            if header in (b"\r\n", b"\n", b""):
                break
        writer.write(b"ping")
        await writer.drain()
        echoed = await asyncio.wait_for(reader.read(1024), timeout=5)
        assert echoed == b"echo:ping"
        writer.close()
    finally:
        await proxy.stop()
        server.close()
        await server.wait_closed()
