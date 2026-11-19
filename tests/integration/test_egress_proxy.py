"""Opt-in integration test for the scoped egress proxy.

The test builds the real container layout: an internal engagement network a
runner sits on, an egress segment that carries a default route, a target
container on that segment, and the proxy container that joins both.  A client
container on the internal network plays the runner: it has no route of its
own, so every request it makes has to go through the proxy.

What the test proves against a real Docker endpoint:

* an authorised target is reachable through the proxy;
* a target the scope does not name is refused by the proxy;
* the Docker host (the egress gateway) is refused even when the scope names
  it, so the proxy is not a path to host services;
* the loopback is refused even when the scope names it;
* a client that ignores the proxy has no egress at all;
* a hostname that resolves to a private address is refused until the scope
  names that address explicitly;
* a scope change, applied by restarting the proxy, drops an existing tunnel
  and refuses the target afterwards.

These tests are skipped unless ``HAIBOX_RUN_INTEGRATION=1`` and a dedicated
``haibox`` Docker context is available.
"""

from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from haibox.errors import HAIBOXError
from haibox.models import DockerSettings, Scope
from haibox.runtime.base import ContainerRuntime
from haibox.runtime.docker_cli import DockerCli
from haibox.runtime.egress_spec import EgressProxySpec
from haibox.scope import scope_to_json

RUN_INTEGRATION = os.environ.get("HAIBOX_RUN_INTEGRATION") == "1"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUN_INTEGRATION,
        reason="set HAIBOX_RUN_INTEGRATION=1 to run against a reviewed Docker endpoint",
    ),
]

IMAGE = os.environ.get("HAIBOX_TEST_IMAGE", "haibox/core:0.1.0")
TARGET_PORT = 8080
#: An address in the documentation range: the proxy must refuse it before it
#: opens a socket, whatever the scope says.
UNSCOPED_TARGET = "203.0.113.7"
_TARGET_SERVER = (
    "import http.server;"
    f"http.server.HTTPServer(('0.0.0.0', {TARGET_PORT}), "
    "http.server.SimpleHTTPRequestHandler).serve_forever()"
)


@pytest.fixture
def runtime() -> Iterator[ContainerRuntime]:
    context = os.environ.get("HAIBOX_DOCKER_CONTEXT", "haibox")
    cli = DockerCli(DockerSettings(context=context))
    try:
        cli.ensure_available()
    except HAIBOXError as exc:
        pytest.skip(f"dedicated Docker context {context!r} is unavailable: {exc}")
    yield cli


def _docker(context: str, *args: str) -> str:
    result = subprocess.run(
        ["docker", "--context", context, *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def _container_ip(context: str, name: str, network: str | None = None) -> str:
    if network is None:
        expression = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    else:
        expression = (
            "{{range $k, $v := .NetworkSettings.Networks}}"
            f'{{{{if eq $k "{network}"}}}}{{{{ $v.IPAddress }}}}{{{{end}}}}'
            "{{end}}"
        )
    address = _docker(context, "inspect", "-f", expression, name)
    assert address, f"container {name} has no address"
    return address


def _client(
    runtime: ContainerRuntime,
    network: str,
    url: str,
    *,
    proxy: str | None = None,
) -> tuple[int, str]:
    """Run curl in a client container on the internal network."""

    # The entrypoint is curl itself, so the arguments must not repeat it.
    command = [
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "20",
        "--output",
        "/dev/null",
    ]
    if proxy:
        command.extend(["--proxy", proxy])
    else:
        command.extend(["--noproxy", "*"])
    command.extend(["--write-out", "%{http_code}", url])
    result = runtime.run_ephemeral(
        IMAGE,
        command,
        timeout=60,
        network=network,
        user="65534:65534",
        entrypoint="curl",
    )
    return result.exit_code, result.stdout.strip()


def _wait_for_proxy(
    runtime: ContainerRuntime, network: str, url: str, *, proxy: str
) -> tuple[int, str]:
    """Wait until the proxy answers (200 or 403), not until it allows."""

    result = (1, "000")
    for _ in range(40):
        result = _client(runtime, network, url, proxy=proxy)
        if result[1] in ("200", "403"):
            return result
        time.sleep(0.5)
    return result


def _atomic_scope(path: Path, scope: Scope) -> None:
    """Replace the scope file the way the CLI does (new inode)."""

    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(scope_to_json(scope), encoding="utf-8")
    temporary.chmod(0o644)
    temporary.replace(path)


def _connect_tunnel(proxy_host: str, proxy_port: int, target: str, port: int) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=15)
    sock.sendall(f"CONNECT {target}:{port} HTTP/1.1\r\nHost: {target}:{port}\r\n\r\n".encode())
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    assert response.startswith(b"HTTP/1.1 200"), response
    return sock


def test_the_proxy_allows_the_scope_and_refuses_everything_else(
    runtime: ContainerRuntime, tmp_path: Path
) -> None:
    context = os.environ.get("HAIBOX_DOCKER_CONTEXT", "haibox")
    engagement_id = f"it-egress-{uuid.uuid4().hex[:8]}"
    engagement_network = f"haibox-{engagement_id}-net"
    egress_network = f"{engagement_network}-egress"
    target_name = f"{engagement_id}-target"

    # Everything created here is removed in the finally block, including
    # when the setup itself fails half way through.
    #
    # The engagement network is the internal one the runner sits on.  The
    # test uses the ``isolated`` label because the scoped profile also
    # requires the host nftables policy, which needs root; the policy is
    # applied when a scoped runner is created, not when the proxy is built.
    target_started = False
    try:
        runtime.network_create(engagement_network, engagement_id, "isolated")
        runtime.egress_network_create(egress_network, engagement_id)
        egress = runtime.network_inspect(egress_network)
        gateway = egress.gateway
        assert gateway, "the egress segment has no gateway address"

        # A target container on the egress segment plays the internet.  The
        # Docker host is never a target: it is the default gateway, and the
        # proxy must refuse it.
        _docker(
            context,
            "run",
            "-d",
            "--name",
            target_name,
            "--network",
            egress_network,
            "--user",
            "65534:65534",
            "--workdir",
            "/tmp",
            "--entrypoint",
            "python3",
            IMAGE,
            "-c",
            _TARGET_SERVER,
        )
        target_started = True
        target_ip = _container_ip(context, target_name, egress_network)

        # The first scope names only the target's *hostname* (Docker DNS).
        # The host gateway is named as well: the proxy must still refuse it.
        scope_file = tmp_path / "scope.json"
        _atomic_scope(
            scope_file,
            Scope(allowed=[target_name, gateway], allowed_ports=[TARGET_PORT]),
        )

        import haibox

        spec = EgressProxySpec(
            engagement_id=engagement_id,
            network=engagement_network,
            egress_network=egress_network,
            scope_file=scope_file,
            package_root=Path(haibox.__file__).resolve().parent,
            uid=65534,
            gid=65534,
        )
        runtime.create_egress_proxy(spec)
        runtime.start_container(spec.name)

        # The proxy is up: the literal address is refused because the scope
        # names only the hostname, not the address it resolves to.
        by_address = _wait_for_proxy(
            runtime,
            engagement_network,
            f"http://{target_ip}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert by_address[1] == "403", by_address

        # The hostname resolves to a private address.  A hostname entry does
        # not authorise private space, so the request is refused until the
        # scope names the address explicitly.
        by_name = _client(
            runtime,
            engagement_network,
            f"http://{target_name}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert by_name[1] == "403", by_name
        assert by_name[0] != 0

        refused = _client(
            runtime,
            engagement_network,
            f"http://{UNSCOPED_TARGET}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert refused[0] != 0
        assert refused[1] == "403"

        # The host gateway is host infrastructure: refused even though the
        # scope names it, because an authorised hostname must not become a
        # way to reach host services.
        host_target = _client(
            runtime,
            engagement_network,
            f"http://{gateway}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert host_target[0] != 0
        assert host_target[1] == "403"

        loopback = _client(
            runtime,
            engagement_network,
            f"http://127.0.0.1:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert loopback[0] != 0
        assert loopback[1] == "403"

        # A client that ignores the proxy has no route at all.
        direct = _client(
            runtime,
            engagement_network,
            f"http://{target_ip}:{TARGET_PORT}/",
        )
        assert direct[0] != 0
        assert direct[1] != "200"

        # Widen the scope with the explicit private address and restart the
        # proxy: the hostname and the address are now both authorised.
        _atomic_scope(
            scope_file,
            Scope(allowed=[target_name, target_ip], allowed_ports=[TARGET_PORT]),
        )
        runtime.restart_container(spec.name)

        widened = _wait_for_proxy(
            runtime,
            engagement_network,
            f"http://{target_name}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert widened[0] == 0, widened
        assert widened[1] == "200"

        widened_address = _client(
            runtime,
            engagement_network,
            f"http://{target_ip}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert widened_address[0] == 0, widened_address
        assert widened_address[1] == "200"
    finally:
        if target_started:
            subprocess.run(
                ["docker", "--context", context, "rm", "-f", target_name],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        if runtime.inspect_container_optional(f"haibox-egress-{engagement_id}") is not None:
            runtime.remove_container(f"haibox-egress-{engagement_id}", force=True)
        if runtime.network_exists(engagement_network):
            runtime.network_remove(engagement_network, network_profile="isolated")
        if runtime.network_exists(egress_network):
            runtime.egress_network_remove(egress_network, engagement_id)


def test_a_scope_change_drops_open_connections_and_tightens_egress(
    runtime: ContainerRuntime, tmp_path: Path
) -> None:
    """The proxy is restarted on a scope edit; the old policy stops applying."""

    context = os.environ.get("HAIBOX_DOCKER_CONTEXT", "haibox")
    engagement_id = f"it-egress-{uuid.uuid4().hex[:8]}"
    engagement_network = f"haibox-{engagement_id}-net"
    egress_network = f"{engagement_network}-egress"
    target_name = f"{engagement_id}-target"

    target_started = False
    try:
        runtime.network_create(engagement_network, engagement_id, "isolated")
        runtime.egress_network_create(egress_network, engagement_id)
        _docker(
            context,
            "run",
            "-d",
            "--name",
            target_name,
            "--network",
            egress_network,
            "--user",
            "65534:65534",
            "--workdir",
            "/tmp",
            "--entrypoint",
            "python3",
            IMAGE,
            "-c",
            _TARGET_SERVER,
        )
        target_started = True
        target_ip = _container_ip(context, target_name, egress_network)

        scope_file = tmp_path / "scope.json"
        _atomic_scope(scope_file, Scope(allowed=[target_ip], allowed_ports=[TARGET_PORT]))

        import haibox

        spec = EgressProxySpec(
            engagement_id=engagement_id,
            network=engagement_network,
            egress_network=egress_network,
            scope_file=scope_file,
            package_root=Path(haibox.__file__).resolve().parent,
            uid=65534,
            gid=65534,
        )
        runtime.create_egress_proxy(spec)
        runtime.start_container(spec.name)
        allowed = _wait_for_proxy(
            runtime,
            engagement_network,
            f"http://{target_ip}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert allowed[0] == 0, allowed

        proxy_ip = _container_ip(context, spec.name, engagement_network)

        # A client container on the engagement network opens the tunnel (the
        # host cannot reach a container on an --internal network).  It holds
        # the tunnel open, then reports whether the proxy dropped it.
        script = (
            "import socket,sys,time\n"
            f"s=socket.create_connection(({proxy_ip!r},{spec.port}),timeout=10)\n"
            f"s.sendall(b'CONNECT {target_ip}:{TARGET_PORT} HTTP/1.1\\r\\n"
            "Host: target\\r\\n\\r\\n')\n"
            "data=b''\n"
            "while b'\\r\\n\\r\\n' not in data:\n"
            "    chunk=s.recv(4096)\n"
            "    if not chunk:\n"
            "        print('no-handshake');sys.exit(3)\n"
            "    data+=chunk\n"
            "print('handshake',data.split(b'\\r\\n')[0].decode(),flush=True)\n"
            "time.sleep(4)\n"
            "s.settimeout(5)\n"
            "try:\n"
            "    tail=s.recv(4096)\n"
            "except Exception as exc:\n"
            "    print('closed',type(exc).__name__,flush=True);sys.exit(0)\n"
            "if not tail:\n"
            "    print('closed-eof',flush=True);sys.exit(0)\n"
            "print('still-open',tail,flush=True);sys.exit(1)\n"
        )
        outcome: dict[str, object] = {}

        def open_tunnel() -> None:
            result = runtime.run_ephemeral(
                IMAGE,
                ["-c", script],
                timeout=60,
                network=engagement_network,
                user="65534:65534",
                entrypoint="python3",
            )
            outcome["exit"] = result.exit_code
            outcome["stdout"] = result.stdout
            outcome["stderr"] = result.stderr

        worker = threading.Thread(target=open_tunnel, daemon=True)
        worker.start()
        time.sleep(2)

        # Tighten the scope: the target is no longer authorised.  The proxy
        # reads the scope file at start, so it has to be restarted — that is
        # exactly what `haibox scope edit` does.
        _atomic_scope(scope_file, Scope(allowed=[UNSCOPED_TARGET], allowed_ports=[TARGET_PORT]))
        runtime.restart_container(spec.name)
        worker.join(timeout=60)
        assert not worker.is_alive(), "the tunnel client did not finish"
        assert outcome.get("exit") == 0, outcome
        assert "handshake HTTP/1.1 200" in str(outcome.get("stdout")), outcome
        assert "closed" in str(outcome.get("stdout")), outcome

        refused = _client(
            runtime,
            engagement_network,
            f"http://{target_ip}:{TARGET_PORT}/",
            proxy=spec.url,
        )
        assert refused[0] != 0
        assert refused[1] == "403"
    finally:
        if target_started:
            subprocess.run(
                ["docker", "--context", context, "rm", "-f", target_name],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        if runtime.inspect_container_optional(f"haibox-egress-{engagement_id}") is not None:
            runtime.remove_container(f"haibox-egress-{engagement_id}", force=True)
        if runtime.network_exists(engagement_network):
            runtime.network_remove(engagement_network, network_profile="isolated")
        if runtime.network_exists(egress_network):
            runtime.egress_network_remove(egress_network, engagement_id)
