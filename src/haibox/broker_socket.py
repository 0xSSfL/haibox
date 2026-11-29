"""Local Unix-domain transport for the restricted AI broker (ADR-0020).

The socket is *not* a Docker socket and never carries Docker API traffic. It
accepts one JSON request per connection from the operating-system user that
owns the broker, authenticates the bearer token, applies the policy, and then
calls one of a small set of handlers registered by name. There is no generic
command passthrough: an operation that has no handler is refused even if the
policy would allow it.

The transport itself holds no runtime and cannot open a container. Anything
that needs Docker lives in a handler supplied by the caller, and that handler
receives only the validated :class:`BrokerRequest`.
"""

from __future__ import annotations

import contextlib
import json
import os
import select
import socket
import struct
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from haibox.broker import (
    BrokerDecision,
    BrokerPolicy,
    BrokerRequest,
    require_broker_request,
)
from haibox.errors import ValidationError
from haibox.gui.credentials import ensure_private_directory
from haibox.models import ActionClass

SO_PEERCRED = 17  # Linux
_REQUEST_KEYS = frozenset({"engagement", "operation", "action_class", "argv", "token"})
_DEFAULT_LIMITS = 64 * 1024


@dataclass(frozen=True)
class BrokerLimits:
    """Hard bounds for the socket transport."""

    max_request_bytes: int = _DEFAULT_LIMITS
    read_timeout: float = 10.0
    shutdown_timeout: float = 2.0
    listen_backlog: int = 8

    def __post_init__(self) -> None:
        if not 256 <= self.max_request_bytes <= 1024 * 1024:
            raise ValidationError("max_request_bytes must be between 256 and 1048576")
        if not 0.5 <= self.read_timeout <= 60:
            raise ValidationError("read_timeout must be between 0.5 and 60 seconds")
        if not 0.1 <= self.shutdown_timeout <= 30:
            raise ValidationError("shutdown_timeout must be between 0.1 and 30 seconds")
        if not 1 <= self.listen_backlog <= 64:
            raise ValidationError("listen_backlog must be between 1 and 64")


@dataclass
class BrokerDispatcher:
    """A fixed map of operations a broker is willing to perform.

    Handlers are registered explicitly by the caller. A request for an
    operation with no handler is refused; there is no fallback path that could
    reach a generic runtime.
    """

    handlers: dict[str, Callable[[BrokerRequest], dict[str, Any]]] = field(
        default_factory=dict
    )

    def register(
        self, operation: str, handler: Callable[[BrokerRequest], dict[str, Any]]
    ) -> None:
        if operation in self.handlers:
            raise ValidationError(f"a broker handler is already registered for {operation!r}")
        self.handlers[operation] = handler

    def dispatch(self, request: BrokerRequest) -> dict[str, Any]:
        handler = self.handlers.get(request.operation)
        if handler is None:
            return {"code": "operation_not_implemented", "result": None}
        return {"code": "ok", "result": handler(request)}

    def operations(self) -> tuple[str, ...]:
        return tuple(sorted(self.handlers))


def parse_request(raw: bytes) -> BrokerRequest:
    """Parse one bounded JSON request, refusing unknown keys and bad shapes."""

    if not raw or len(raw) > _DEFAULT_LIMITS:
        raise ValidationError("broker request is empty or too large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("broker request is not valid UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise ValidationError("broker request must be a JSON object")
    unknown = set(payload) - _REQUEST_KEYS
    if unknown:
        raise ValidationError(f"broker request has unknown fields: {sorted(unknown)}")
    if "engagement" not in payload or "operation" not in payload:
        raise ValidationError("broker request needs 'engagement' and 'operation'")
    raw_class = str(payload.get("action_class", "read_only"))
    try:
        action_class = ActionClass(raw_class)
    except ValueError as exc:
        raise ValidationError(f"invalid broker action class: {raw_class!r}") from exc
    return BrokerRequest(
        engagement_id=str(payload["engagement"]),
        operation=str(payload["operation"]),
        action_class=action_class,
        argv=tuple(str(item) for item in payload.get("argv", [])),
        token=str(payload.get("token", "")),
    )


class BrokerServer:
    """Serve one policy-bound request per Unix-socket connection."""

    def __init__(
        self,
        socket_path: Path,
        policy: BrokerPolicy,
        token_digest: str,
        dispatcher: BrokerDispatcher,
        *,
        limits: BrokerLimits | None = None,
    ) -> None:
        self.socket_path = Path(socket_path).expanduser().absolute()
        self.policy = policy
        self.token_digest = token_digest
        self.dispatcher = dispatcher
        self.limits = limits or BrokerLimits()
        self.stop = threading.Event()
        self._listener: socket.socket | None = None

    # ------------------------------------------------------------------ setup
    def _listen(self) -> socket.socket:
        try:
            ensure_private_directory(self.socket_path.parent)
        except Exception as exc:  # a bad directory is a failed start, never a pass
            raise ValidationError(str(exc)) from exc
        if self.socket_path.exists() or self.socket_path.is_symlink():
            raise ValidationError(f"broker socket already exists: {self.socket_path}")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            listener.bind(str(self.socket_path))
            bound = True
            self.socket_path.chmod(0o600)
            listener.listen(self.limits.listen_backlog)
        except OSError as exc:
            listener.close()
            if bound:
                with contextlib.suppress(OSError):
                    self.socket_path.unlink(missing_ok=True)
            raise ValidationError(f"cannot bind the broker socket: {exc}") from exc
        listener.settimeout(0.5)
        self._listener = listener
        return listener

    @staticmethod
    def peer_uid(client: socket.socket) -> int | None:
        try:
            raw = client.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        except OSError:
            return None
        try:
            _pid, uid, _gid = struct.unpack("3i", raw)
        except struct.error:
            return None
        return uid

    def _authenticate_peer(self, client: socket.socket) -> bool:
        """Only the owner of the broker may connect."""

        return self.peer_uid(client) == os.getuid()

    # --------------------------------------------------------------- decision
    def evaluate(self, raw: bytes) -> tuple[BrokerDecision, dict[str, Any]]:
        """Parse, authenticate, authorize, and dispatch one request.

        A malformed request or a refusal returns an empty result; a handler is
        only reached after every check passes.
        """

        try:
            request = parse_request(raw)
        except (ValidationError, ValueError) as exc:
            return (
                BrokerDecision(False, "invalid_request", str(exc)),
                {},
            )
        decision = require_broker_request(self.policy, request, self.token_digest)
        if not decision.allowed:
            return decision, {}
        return decision, self.dispatcher.dispatch(request)

    # ---------------------------------------------------------------- serving
    def serve_client(self, client: socket.socket) -> None:
        """Serve one connection and close it, whatever happens."""

        try:
            if not self._authenticate_peer(client):
                return
            client.settimeout(self.limits.read_timeout)
            chunks: list[bytes] = []
            total = 0
            while b"\n" not in b"".join(chunks):
                chunk = client.recv(min(4096, self.limits.max_request_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > self.limits.max_request_bytes:
                    break
            raw = b"".join(chunks)
            decision, result = self.evaluate(raw.split(b"\n", 1)[0])
            response = {
                "allowed": decision.allowed,
                "code": decision.code,
                "reason": decision.reason,
                "result": result,
            }
            with contextlib.suppress(OSError):
                client.sendall(json.dumps(response, sort_keys=True).encode("utf-8") + b"\n")
        except (OSError, TimeoutError):
            return
        finally:
            with contextlib.suppress(OSError):
                client.close()

    def serve_forever(self) -> int:
        """Serve clients until :meth:`request_stop` is called."""

        listener = self._listen()
        self._listener = listener
        try:
            while not self.stop.is_set():
                try:
                    ready, _, _ = select.select([listener], [], [], 0.5)
                except InterruptedError:
                    continue
                except (OSError, ValueError):
                    break
                if not ready:
                    continue
                try:
                    client, _ = listener.accept()
                except OSError:
                    continue
                self.serve_client(client)
        finally:
            listener.close()
            self._listener = None
            with contextlib.suppress(OSError):
                self.socket_path.unlink(missing_ok=True)
        return 0

    def serve_once(self) -> int:
        """Accept and serve one client, then stop. Used for a bounded daemon run."""

        listener = self._listen()
        self._listener = listener
        try:
            client, _ = listener.accept()
            self.serve_client(client)
        finally:
            listener.close()
            self._listener = None
            with contextlib.suppress(OSError):
                self.socket_path.unlink(missing_ok=True)
        return 0

    def request_stop(self) -> None:
        self.stop.set()
        listener = self._listener
        if listener is not None:
            with contextlib.suppress(OSError):
                listener.close()


def build_host_dispatcher(
    manager: Any,
    runtime: Any,
) -> BrokerDispatcher:
    """Build the read-only handlers the host can serve without a runner.

    These handlers never accept a command from the client: they return a
    snapshot of host-side state for the named engagement. `run` is deliberately
    absent until the separate AI runner image exists.
    """

    dispatcher = BrokerDispatcher()

    def status(request: BrokerRequest) -> dict[str, Any]:
        engagement = manager.load(request.engagement_id)
        return {
            "engagement": engagement.id,
            "profile": engagement.profile,
            "network_mode": engagement.runtime.network_mode,
            "scope_hash": engagement.scope_hash,
        }

    def scope_show(request: BrokerRequest) -> dict[str, Any]:
        scope = manager.scope(request.engagement_id)
        return {
            "allowed": list(scope.allowed),
            "excluded": list(scope.excluded),
            "allowed_ports": list(scope.allowed_ports),
        }

    def container_status(request: BrokerRequest) -> dict[str, Any]:
        engagement = manager.load(request.engagement_id)
        info = runtime.inspect_container_optional(engagement.runtime.container_name)
        if info is None:
            return {"running": False, "state": "absent"}
        return {"running": info.running, "state": info.state or "unknown"}

    dispatcher.register("engagement.status", status)
    dispatcher.register("scope.show", scope_show)
    dispatcher.register("container.status", container_status)
    return dispatcher


__all__ = [
    "BrokerDispatcher",
    "BrokerLimits",
    "BrokerServer",
    "build_host_dispatcher",
    "parse_request",
]
