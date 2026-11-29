"""Unit tests for the broker's Unix-socket transport (ADR-0020).

These tests use real Unix-domain sockets in a temporary directory.  They need
no Docker and no model: the point is the transport's own guarantees — a
private socket, an owner-only peer, a bounded request, a token that must match,
and a dispatcher that has no generic passthrough.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
from pathlib import Path

import pytest

from haibox.broker import BrokerPolicy, hash_token
from haibox.broker_socket import (
    BrokerDispatcher,
    BrokerLimits,
    BrokerServer,
    build_host_dispatcher,
    parse_request,
)
from haibox.errors import ValidationError
from haibox.models import ActionClass

TOKEN = "correct-token-value"


# ------------------------------------------------------------------ parsing


def _encode(**fields: object) -> bytes:
    return json.dumps(fields).encode("utf-8")


def test_parse_request_accepts_a_minimal_request() -> None:
    request = parse_request(_encode(engagement="demo", operation="run", token="t"))
    assert request.engagement_id == "demo"
    assert request.operation == "run"
    assert request.action_class is ActionClass.read_only
    assert request.argv == ()


def test_parse_request_reads_every_field() -> None:
    request = parse_request(
        _encode(
            engagement="demo",
            operation="run",
            action_class="enumerate",
            argv=["nmap", "-sV", "10.10.10.5"],
            token="t",
        )
    )
    assert request.action_class is ActionClass.enumerate
    assert request.argv == ("nmap", "-sV", "10.10.10.5")


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b"[]",
        b'"string"',
        b'{"engagement": "demo"}',
        b'{"operation": "run"}',
        b'{"engagement": "demo", "operation": "run", "extra": 1}',
    ],
)
def test_parse_request_refuses_bad_shapes(raw: bytes) -> None:
    with pytest.raises(ValidationError):
        parse_request(raw)


def test_parse_request_refuses_an_oversized_body() -> None:
    huge = _encode(engagement="demo", operation="run", token="x" * (70 * 1024))
    with pytest.raises(ValidationError):
        parse_request(huge)


# --------------------------------------------------------------- dispatcher


def test_dispatcher_has_no_generic_passthrough() -> None:
    dispatcher = BrokerDispatcher()
    request = parse_request(_encode(engagement="demo", operation="run", token="t"))
    result = dispatcher.dispatch(request)
    assert result["code"] == "operation_not_implemented"
    assert result["result"] is None


def test_dispatcher_refuses_a_duplicate_registration() -> None:
    dispatcher = BrokerDispatcher()
    dispatcher.register("engagement.status", lambda request: {})
    with pytest.raises(ValidationError):
        dispatcher.register("engagement.status", lambda request: {})


def test_dispatcher_calls_the_registered_handler_only() -> None:
    seen: list[str] = []
    dispatcher = BrokerDispatcher()
    dispatcher.register("scope.show", lambda request: seen.append(request.operation) or {})
    request = parse_request(_encode(engagement="demo", operation="scope.show", token="t"))
    assert dispatcher.dispatch(request)["code"] == "ok"
    assert seen == ["scope.show"]


# -------------------------------------------------------------------- limits


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_request_bytes": 1},
        {"max_request_bytes": 2 * 1024 * 1024},
        {"read_timeout": 0.0},
        {"read_timeout": 100},
        {"shutdown_timeout": 0.0},
        {"listen_backlog": 0},
    ],
)
def test_limits_refuse_out_of_range_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        BrokerLimits(**kwargs)  # type: ignore[arg-type]


# ------------------------------------------------------------- socket server


def _policy(ceiling: ActionClass = ActionClass.vulnerability_check) -> BrokerPolicy:
    return BrokerPolicy(engagement_id="demo", ceiling=ceiling)


def _server(tmp_path: Path, policy: BrokerPolicy | None = None) -> BrokerServer:
    dispatcher = BrokerDispatcher()
    dispatcher.register("engagement.status", lambda request: {"engagement": request.engagement_id})
    return BrokerServer(
        tmp_path / "broker" / "broker.sock",
        policy or _policy(),
        hash_token(TOKEN),
        dispatcher,
    )


def _call(socket_path: Path, payload: dict[str, object]) -> dict[str, object]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(socket_path))
        client.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        chunks: list[bytes] = []
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))


@pytest.fixture
def running_server(tmp_path: Path):
    """Start a server thread for one test and always release the socket."""

    server = _server(tmp_path)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    for _ in range(50):
        if server._listener is not None:
            break
        threading.Event().wait(0.1)
    assert server._listener is not None, "the broker socket did not bind"
    yield server
    server.request_stop()
    thread.join(timeout=5)


def test_socket_is_private_and_owner_only(running_server: BrokerServer) -> None:
    socket_path = running_server.socket_path
    assert stat.S_IMODE(socket_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(socket_path.parent.stat().st_mode) == 0o700


def test_an_allowed_request_returns_the_handler_result(running_server: BrokerServer) -> None:
    response = _call(
        running_server.socket_path,
        {"engagement": "demo", "operation": "engagement.status", "token": TOKEN},
    )
    assert response["allowed"] is True
    assert response["code"] == "ok"
    assert response["result"] == {"code": "ok", "result": {"engagement": "demo"}}


def test_a_wrong_token_is_refused(running_server: BrokerServer) -> None:
    response = _call(
        running_server.socket_path,
        {"engagement": "demo", "operation": "engagement.status", "token": "wrong"},
    )
    assert response["allowed"] is False
    assert response["code"] == "bad_token"
    assert response["result"] == {}


def test_a_missing_token_is_refused(running_server: BrokerServer) -> None:
    response = _call(
        running_server.socket_path,
        {"engagement": "demo", "operation": "engagement.status"},
    )
    assert response["allowed"] is False
    assert response["code"] == "missing_token"


def test_exploit_is_refused_over_the_socket(running_server: BrokerServer) -> None:
    response = _call(
        running_server.socket_path,
        {
            "engagement": "demo",
            "operation": "engagement.status",
            "action_class": "exploit",
            "token": TOKEN,
        },
    )
    assert response["allowed"] is False
    assert response["code"] == "exploit_requires_human"


def test_an_operation_without_a_handler_is_not_dispatched(running_server: BrokerServer) -> None:
    # `run` is in the policy allowlist but has no handler in this server, so it
    # is allowed by policy and then refused by the dispatcher.
    response = _call(
        running_server.socket_path,
        {"engagement": "demo", "operation": "run", "token": TOKEN},
    )
    assert response["allowed"] is True
    assert response["result"]["code"] == "operation_not_implemented"


def test_a_mutating_operation_is_refused_before_dispatch(running_server: BrokerServer) -> None:
    response = _call(
        running_server.socket_path,
        {"engagement": "demo", "operation": "container.rm", "token": TOKEN},
    )
    assert response["allowed"] is False
    assert response["code"] == "operation_not_allowed"


def test_a_malformed_request_is_refused(running_server: BrokerServer) -> None:
    response = _call(running_server.socket_path, {"nonsense": True})
    assert response["allowed"] is False
    assert response["code"] == "invalid_request"


def test_the_socket_is_removed_when_the_server_stops(running_server: BrokerServer) -> None:
    path = running_server.socket_path
    assert path.exists()
    running_server.request_stop()
    for _ in range(50):
        if not path.exists():
            break
        threading.Event().wait(0.1)
    assert not path.exists()


def test_binding_refuses_an_existing_socket_file(tmp_path: Path) -> None:
    socket_path = tmp_path / "broker" / "broker.sock"
    socket_path.parent.mkdir(mode=0o700)
    socket_path.write_text("stale", encoding="utf-8")
    server = BrokerServer(socket_path, _policy(), hash_token(TOKEN), BrokerDispatcher())
    with pytest.raises(ValidationError):
        server._listen()


def test_binding_refuses_a_public_directory(tmp_path: Path) -> None:
    parent = tmp_path / "broker"
    parent.mkdir(mode=0o755)
    server = BrokerServer(parent / "broker.sock", _policy(), hash_token(TOKEN), BrokerDispatcher())
    with pytest.raises(ValidationError):
        server._listen()


def test_peer_uid_is_read_from_the_socket(tmp_path: Path) -> None:
    """The transport reads SO_PEERCRED, and accepts only this user."""

    server = _server(tmp_path)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert server.peer_uid(right) == os.getuid()
    finally:
        left.close()
        right.close()


# --------------------------------------------------------- host dispatcher


class _FakeManager:
    def __init__(self) -> None:
        self.scope_calls = 0

    def load(self, engagement_id: str):
        class _Engagement:
            id = engagement_id
            profile = "web-security"
            scope_hash = "abc123"

            class runtime:
                network_mode = "scoped"
                container_name = f"haibox-{engagement_id}"

        return _Engagement()

    def scope(self, engagement_id: str):
        self.scope_calls += 1

        class _Scope:
            allowed = ["10.10.10.0/24"]
            excluded = ["10.10.10.5"]
            allowed_ports = [443]

        return _Scope()


class _FakeRuntime:
    def __init__(self, running: bool = True) -> None:
        self.running = running

    def inspect_container_optional(self, name: str):
        if not self.running:
            return None

        class _Info:
            running = True
            state = "running"

        return _Info()


def test_host_dispatcher_serves_read_only_state() -> None:
    dispatcher = build_host_dispatcher(_FakeManager(), _FakeRuntime())
    request = parse_request(_encode(engagement="demo", operation="engagement.status", token="t"))
    result = dispatcher.dispatch(request)
    assert result["code"] == "ok"
    assert result["result"]["profile"] == "web-security"
    assert result["result"]["network_mode"] == "scoped"


def test_host_dispatcher_reports_scope_without_mutating_it() -> None:
    manager = _FakeManager()
    dispatcher = build_host_dispatcher(manager, _FakeRuntime())
    request = parse_request(_encode(engagement="demo", operation="scope.show", token="t"))
    result = dispatcher.dispatch(request)
    assert result["result"]["excluded"] == ["10.10.10.5"]
    assert result["result"]["allowed_ports"] == [443]
    assert manager.scope_calls == 1


def test_host_dispatcher_reports_an_absent_container() -> None:
    dispatcher = build_host_dispatcher(_FakeManager(), _FakeRuntime(running=False))
    request = parse_request(_encode(engagement="demo", operation="container.status", token="t"))
    result = dispatcher.dispatch(request)
    assert result["result"] == {"running": False, "state": "absent"}


def test_host_dispatcher_does_not_implement_run() -> None:
    """`run` needs the separate AI runner image; it must not be served yet."""

    dispatcher = build_host_dispatcher(_FakeManager(), _FakeRuntime())
    assert "run" not in dispatcher.operations()
    assert dispatcher.operations() == (
        "container.status",
        "engagement.status",
        "scope.show",
    )
