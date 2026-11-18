"""Opt-in integration test for the scoped egress proxy.

The test builds the real container layout: an internal engagement network a
runner sits on, an egress segment that carries a default route, and the proxy
container that joins both.  A client container on the internal network plays
the runner: it has no route of its own, so every request it makes has to go
through the proxy.

What the test proves:

* an authorised destination is reachable through the proxy;
* a destination the scope does not name is refused by the proxy;
* the loopback is refused even when the scope names it;
* a client that ignores the proxy has no egress at all.

These tests are skipped unless ``HAIBOX_RUN_INTEGRATION=1`` and a dedicated
``haibox`` Docker context is available.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from collections.abc import Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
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
HOST_PORT = 18080
#: An address in the documentation range: the proxy must refuse it before it
#: opens a socket, whatever the scope says.
UNSCOPED_TARGET = "203.0.113.7"


@pytest.fixture
def runtime() -> Iterator[ContainerRuntime]:
    context = os.environ.get("HAIBOX_DOCKER_CONTEXT", "haibox")
    cli = DockerCli(DockerSettings(context=context))
    try:
        cli.ensure_available()
    except HAIBOXError as exc:
        pytest.skip(f"dedicated Docker context {context!r} is unavailable: {exc}")
    yield cli


@pytest.fixture
def host_server() -> Iterator[int]:
    """A plain HTTP server on the host, bound to every address."""

    handler = partial(SimpleHTTPRequestHandler, directory="/tmp")
    server = ThreadingHTTPServer(("0.0.0.0", HOST_PORT), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield HOST_PORT
    finally:
        server.shutdown()
        server.server_close()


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


def test_the_proxy_allows_the_scope_and_refuses_everything_else(
    runtime: ContainerRuntime, host_server: int, tmp_path: Path
) -> None:
    engagement_id = f"it-egress-{uuid.uuid4().hex[:8]}"
    engagement_network = f"haibox-{engagement_id}-net"
    egress_network = f"{engagement_network}-egress"

    # Everything created here is removed in the finally block, including
    # when the setup itself fails half way through.
    #
    # The engagement network is the internal one the runner sits on.  The
    # test uses the ``isolated`` label because the scoped profile also
    # requires the host nftables policy, which needs root; the policy is
    # applied when a scoped runner is created, not when the proxy is built.
    try:
        runtime.network_create(engagement_network, engagement_id, "isolated")
        runtime.egress_network_create(egress_network, engagement_id)
        gateway = runtime.network_inspect(egress_network).gateway
        assert gateway, "the egress segment has no gateway address"

        # The scope authorises the host bridge address on the test port only.
        scope_file = tmp_path / "scope.json"
        scope_file.write_text(
            scope_to_json(Scope(allowed=[gateway], allowed_ports=[host_server])),
            encoding="utf-8",
        )
        scope_file.chmod(0o644)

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

        # Give the proxy a moment to bind its port.
        for _ in range(20):
            probe = _client(
                runtime,
                engagement_network,
                f"http://{gateway}:{host_server}/",
                proxy=spec.url,
            )
            if probe[0] == 0:
                break
            time.sleep(0.5)

        allowed = _client(
            runtime,
            engagement_network,
            f"http://{gateway}:{host_server}/",
            proxy=spec.url,
        )
        assert allowed[0] == 0, allowed
        assert allowed[1] == "200"

        refused = _client(
            runtime,
            engagement_network,
            f"http://{UNSCOPED_TARGET}:{host_server}/",
            proxy=spec.url,
        )
        assert refused[0] != 0
        assert refused[1] == "403"

        loopback = _client(
            runtime,
            engagement_network,
            f"http://127.0.0.1:{host_server}/",
            proxy=spec.url,
        )
        assert loopback[0] != 0
        assert loopback[1] == "403"

        # A client that ignores the proxy has no route at all.
        direct = _client(
            runtime,
            engagement_network,
            f"http://{gateway}:{host_server}/",
        )
        assert direct[0] != 0
        assert direct[1] != "200"
    finally:
        if runtime.inspect_container_optional(f"haibox-egress-{engagement_id}") is not None:
            runtime.remove_container(f"haibox-egress-{engagement_id}", force=True)
        if runtime.network_exists(engagement_network):
            runtime.network_remove(engagement_network, network_profile="isolated")
        if runtime.network_exists(egress_network):
            runtime.egress_network_remove(egress_network, engagement_id)
