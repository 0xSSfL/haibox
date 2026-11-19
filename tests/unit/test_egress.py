"""The scope-enforcing egress proxy."""

from __future__ import annotations

import asyncio
import ipaddress
import struct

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
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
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


# --------------------------------------------------------------------------
# Destination validation: the request target is authorised, then every
# resolved address is validated, and the connection is pinned to a validated
# address so a second lookup cannot move it (DNS rebinding).
# --------------------------------------------------------------------------


def _resolver(*answers: str):
    calls: list[tuple[str, int]] = []

    def resolve(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return list(answers)

    return resolve, calls


def _resolve_policy(allowed: list[str], answers: list[str], *, ports: list[int] | None = None):
    resolve, calls = _resolver(*answers)
    policy = EgressPolicy(
        Scope(allowed=allowed, allowed_ports=ports or []),
        resolver=resolve,
    )
    return policy, calls


def test_a_public_hostname_is_pinned_to_its_validated_address() -> None:
    policy, calls = _resolve_policy(["example.test"], ["93.184.216.34"])
    decision = policy.resolve("example.test", 443)
    assert decision.allowed is True
    assert decision.addresses == ("93.184.216.34",)
    # The resolution happens once; the proxy connects to the returned address.
    assert calls == [("example.test", 443)]


def test_a_hostname_resolving_to_the_metadata_address_is_refused() -> None:
    policy, _ = _resolve_policy(["example.test"], ["169.254.169.254"])
    decision = policy.resolve("example.test", 80)
    assert decision.allowed is False
    assert "blocked range" in decision.reason


def test_a_hostname_resolving_to_loopback_is_refused() -> None:
    policy, _ = _resolve_policy(["example.test"], ["127.0.0.1"])
    assert policy.resolve("example.test", 80).allowed is False


def test_a_hostname_resolving_to_a_private_address_needs_an_explicit_rule() -> None:
    policy, _ = _resolve_policy(["internal.test"], ["10.1.2.3"])
    decision = policy.resolve("internal.test", 443)
    assert decision.allowed is False
    assert "not authorise explicitly" in decision.reason

    explicit, _ = _resolve_policy(["internal.test", "10.0.0.0/8"], ["10.1.2.3"])
    allowed = explicit.resolve("internal.test", 443)
    assert allowed.allowed is True
    assert allowed.addresses == ("10.1.2.3",)


def test_a_hostname_resolving_into_an_excluded_network_is_refused() -> None:
    resolve, _ = _resolver("10.9.1.1")
    policy = EgressPolicy(
        Scope(allowed=["example.test", "10.0.0.0/8"], excluded=["10.9.0.0/16"]),
        resolver=resolve,
    )
    decision = policy.resolve("example.test", 443)
    assert decision.allowed is False
    assert "excluded" in decision.reason


def test_one_blocked_answer_refuses_the_whole_hostname() -> None:
    """Multiple DNS answers must not be a way to slip one past validation."""

    policy, _ = _resolve_policy(["example.test"], ["93.184.216.34", "169.254.169.254"])
    decision = policy.resolve("example.test", 80)
    assert decision.allowed is False


def test_an_ipv4_mapped_answer_is_folded_before_the_blocked_check() -> None:
    policy, _ = _resolve_policy(["example.test"], ["::ffff:169.254.169.254"])
    decision = policy.resolve("example.test", 80)
    assert decision.allowed is False
    assert "blocked range" in decision.reason


def test_an_empty_resolution_is_refused() -> None:
    policy, _ = _resolve_policy(["example.test"], [])
    decision = policy.resolve("example.test", 443)
    assert decision.allowed is False
    assert "no address" in decision.reason


def test_a_literal_address_does_not_trigger_a_lookup() -> None:
    policy, calls = _resolve_policy(["192.0.2.10"], ["198.51.100.7"])
    decision = policy.resolve("192.0.2.10", 443)
    assert decision.allowed is True
    assert decision.addresses == ("192.0.2.10",)
    assert calls == []


def test_the_host_gateway_is_refused_even_when_the_scope_names_it() -> None:
    from haibox.egress import blocked_networks_for_container

    policy = EgressPolicy(
        Scope(allowed=["172.17.0.1"], allowed_ports=[80]),
        blocked_networks=blocked_networks_for_container(["172.17.0.1"]),
    )
    decision = policy.resolve("172.17.0.1", 80)
    assert decision.allowed is False
    assert "blocked range" in decision.reason


def test_the_gateway_addresses_are_read_from_the_route_table(tmp_path) -> None:
    from haibox.egress import gateway_addresses

    def hex_address(address: str) -> str:
        return struct.pack("<L", int(ipaddress.IPv4Address(address))).hex()

    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        f"eth0\t00000000\t{hex_address('172.17.0.1')}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n",
        encoding="utf-8",
    )
    route6 = tmp_path / "route6"
    route6.write_text(
        "00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00 "
        "fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n",
        encoding="utf-8",
    )
    assert gateway_addresses(route, route6) == ["172.17.0.1", "fe80::1"]


def test_the_proxy_relays_a_hostname_by_pinned_address() -> None:
    asyncio.run(_proxy_relays_a_hostname())


async def _proxy_relays_a_hostname() -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"echo:" + data)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    target_port = server.sockets[0].getsockname()[1]
    resolve, calls = _resolver("127.0.0.1")
    policy = EgressPolicy(
        Scope(allowed=["localhost", "127.0.0.1"], allowed_ports=[target_port]),
        blocked_networks=(),
        resolver=resolve,
    )
    proxy = EgressProxy(policy, host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    proxy_port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        request = (
            f"CONNECT localhost:{target_port} HTTP/1.1\r\nHost: localhost:{target_port}\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 200")
        while True:
            header = await asyncio.wait_for(reader.readline(), timeout=5)
            if header in (b"\r\n", b"\n", b""):
                break
        writer.write(b"ping")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(1024), timeout=5) == b"echo:ping"
        writer.close()
    finally:
        await proxy.stop()
        server.close()
        await server.wait_closed()
    # One resolution for one request, and the connection used the result.
    assert calls == [("localhost", target_port)]


def test_the_proxy_refuses_a_hostname_that_resolves_to_the_metadata_address() -> None:
    asyncio.run(_proxy_refuses_a_metadata_hostname())


async def _proxy_refuses_a_metadata_hostname() -> None:
    resolve, _ = _resolver("169.254.169.254")
    policy = EgressPolicy(Scope(allowed=["metadata.test"]), resolver=resolve)
    proxy = EgressProxy(policy, host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT metadata.test:80 HTTP/1.1\r\nHost: metadata.test:80\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 403")
        writer.close()
    finally:
        await proxy.stop()


def test_an_oversized_request_head_is_refused() -> None:
    asyncio.run(_proxy_refuses_oversized_headers())


async def _proxy_refuses_oversized_headers() -> None:
    policy = EgressPolicy(Scope(allowed=["192.0.2.10"]))
    proxy = EgressProxy(policy, host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        headers = "".join(f"X-Pad-{index}: value\r\n" for index in range(200))
        writer.write(f"GET http://192.0.2.10/ HTTP/1.1\r\n{headers}\r\n".encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 400")
        writer.close()
    finally:
        await proxy.stop()


def test_the_authority_parser_handles_ipv6_and_refuses_userinfo() -> None:
    from haibox.egress import _split_authority

    assert _split_authority("example.test") == ("example.test", 80)
    assert _split_authority("example.test:8080") == ("example.test", 8080)
    assert _split_authority("[2001:db8::1]") == ("2001:db8::1", 80)
    assert _split_authority("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert _split_authority("user@example.test") is None
    assert _split_authority("2001:db8::1") is None
    assert _split_authority("example.test:notaport") is None


def test_the_proxy_refuses_an_unbracketed_ipv6_connect_target() -> None:
    asyncio.run(_proxy_refuses_a_bare_ipv6_target())


async def _proxy_refuses_a_bare_ipv6_target() -> None:
    # ``rpartition(":")`` would read this as host "::" and port 1, i.e. a
    # different destination from the one the client wrote.
    proxy = EgressProxy(_policy(["::1"], [1]), host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT ::1 HTTP/1.1\r\nHost: ::1\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 400")
        writer.close()
    finally:
        await proxy.stop()


def test_the_proxy_answers_a_malformed_host_with_a_bad_request() -> None:
    asyncio.run(_proxy_refuses_a_malformed_host())


async def _proxy_refuses_a_malformed_host() -> None:
    proxy = EgressProxy(_policy(["192.0.2.10"], [443]), host="127.0.0.1", port=0)
    await proxy.start()
    assert proxy._server is not None
    port = proxy._server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT a*b.example:443 HTTP/1.1\r\nHost: a*b.example:443\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=5)
        assert response.startswith(b"HTTP/1.1 400")
        writer.close()
    finally:
        await proxy.stop()
