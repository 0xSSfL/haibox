"""Fakes for unit tests.

The fake runtime implements the same protocol as :class:`DockerCli` so the
CLI and services can be exercised without a Docker daemon.  The scripted
runner does the same for the Docker CLI adapter itself.
"""

from __future__ import annotations

import dataclasses
import io
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from haibox.errors import ContainerError, RuntimeFailure
from haibox.models import NetworkProfile, Scope
from haibox.runtime.base import (
    ContainerInfo,
    ContainerStats,
    ExecResult,
    ExecStream,
    ImageInfo,
    NetworkInfo,
)
from haibox.runtime.egress_spec import EgressProxySpec
from haibox.runtime.process import ProcessResult, ProcessStream
from haibox.runtime.spec import ContainerSpec
from haibox.runtime.vpn_spec import VpnGatewaySpec


@dataclass
class FakeRuntime:
    """In-memory ContainerRuntime used by unit and CLI tests."""

    server_version: str = "fake-29.0"
    available: bool = True
    ephemeral_result: ExecResult = field(
        default_factory=lambda: ExecResult(exit_code=0, stdout="", stderr="")
    )
    build_output: str = "fake build output"
    containers: dict[str, ContainerInfo] = field(default_factory=dict)
    networks: dict[str, str] = field(default_factory=dict)
    network_profiles: dict[str, str] = field(default_factory=dict)
    vpn_networks: dict[str, str] = field(default_factory=dict)
    egress_networks: dict[str, str] = field(default_factory=dict)
    connected: dict[str, set[str]] = field(default_factory=dict)
    policies: dict[str, Scope] = field(default_factory=dict)
    missing_images: set[str] = field(default_factory=set)
    calls: list[tuple[str, tuple[Any, ...]]] = field(default_factory=list)
    exec_results: list[ExecResult] = field(default_factory=list)
    detached_commands: list[tuple[str, ...]] = field(default_factory=list)
    written_inputs: list[bytes] = field(default_factory=list)

    def _record(self, name: str, *args: Any) -> None:
        self.calls.append((name, args))

    def called(self, name: str) -> list[tuple[Any, ...]]:
        return [args for call, args in self.calls if call == name]

    # ------------------------------------------------------------------ daemon
    def ensure_available(self) -> str:
        self._record("ensure_available")
        if not self.available:
            raise RuntimeFailure("fake Docker daemon is unavailable")
        return self.server_version

    # ---------------------------------------------------------------- networks
    def network_create(
        self,
        name: str,
        engagement_id: str,
        network_profile: NetworkProfile | None = None,
    ) -> None:
        self._record("network_create", name, engagement_id, network_profile)
        self.networks.setdefault(name, engagement_id)
        if network_profile:
            self.network_profiles[name] = network_profile

    def network_exists(self, name: str) -> bool:
        self._record("network_exists", name)
        return (
            name == "none"
            or name in self.networks
            or name in self.vpn_networks
            or name in self.egress_networks
        )

    def network_inspect(self, name: str) -> NetworkInfo:
        self._record("network_inspect", name)
        if name not in self.networks:
            raise ContainerError(f"network not found: {name}")
        profile = self.network_profiles.get(name)
        return NetworkInfo(
            id="fake-network-id-000000",
            name=name,
            driver="bridge",
            internal=True,
            labels={
                "haibox.managed": "true",
                "haibox.engagement": self.networks[name],
                "haibox.network-profile": profile or "isolated",
            },
            gateway_mode_ipv4="isolated",
            gateway_mode_ipv6="isolated",
            subnet=None,
            gateway=None,
        )

    def network_remove(self, name: str, network_profile: NetworkProfile | None = None) -> None:
        self._record("network_remove", name, network_profile)
        if name not in self.networks:
            raise ContainerError(f"network not found: {name}")
        del self.networks[name]
        self.network_profiles.pop(name, None)

    def ensure_network(
        self,
        name: str,
        engagement_id: str,
        network_profile: NetworkProfile | None = None,
    ) -> None:
        self._record("ensure_network", name, engagement_id, network_profile)
        if name == "none":
            return
        self.network_create(name, engagement_id, network_profile)

    def network_connect(self, container: str, network: str) -> None:
        self._record("network_connect", container, network)
        if container not in self.containers:
            raise ContainerError(f"container not found: {container}")
        self.connected.setdefault(container, set()).add(network)

    def egress_network_create(self, name: str, engagement_id: str) -> None:
        self._record("egress_network_create", name, engagement_id)
        self.egress_networks.setdefault(name, engagement_id)

    def egress_network_remove(self, name: str, engagement_id: str) -> None:
        self._record("egress_network_remove", name, engagement_id)
        if self.egress_networks.get(name) != engagement_id:
            raise ContainerError(f"egress network not found or not owned: {name}")
        del self.egress_networks[name]

    def vpn_network_create(self, name: str, vpn_name: str) -> None:
        self._record("vpn_network_create", name, vpn_name)
        self.vpn_networks.setdefault(name, vpn_name)

    def vpn_network_remove(self, name: str, vpn_name: str) -> None:
        self._record("vpn_network_remove", name, vpn_name)
        if self.vpn_networks.get(name) != vpn_name:
            raise ContainerError(f"VPN network not found or not owned: {name}")
        del self.vpn_networks[name]

    # ------------------------------------------------------------------ policy
    def apply_policy(self, scope: Scope, bridge: str, engagement_id: str) -> None:
        self._record("apply_policy", scope, bridge, engagement_id)
        self.policies[engagement_id] = scope

    def verify_policy(self, scope: Scope, bridge: str, engagement_id: str) -> None:
        self._record("verify_policy", scope, bridge, engagement_id)
        if engagement_id not in self.policies:
            raise ContainerError(f"no policy for engagement: {engagement_id}")
        if self.policies[engagement_id] != scope:
            raise ContainerError(f"policy for engagement {engagement_id} does not match the scope")

    def remove_policy(self, engagement_id: str) -> None:
        self._record("remove_policy", engagement_id)
        self.policies.pop(engagement_id, None)

    # -------------------------------------------------------------- containers
    def create_container(self, spec: ContainerSpec, *, scope_hash: str = "") -> str:
        self._record("create_container", spec, scope_hash)
        if spec.name in self.containers:
            raise ContainerError(f"container already exists: {spec.name}")
        container_id = f"fake-{len(self.containers) + 1:04d}"
        self.containers[spec.name] = ContainerInfo(
            id=container_id,
            name=spec.name,
            image=spec.image,
            state="created",
            status="Created",
            labels=dict(spec.labels),
            network_mode=spec.network,
            networks=(spec.network,),
        )
        return container_id

    def create_egress_proxy(self, spec: EgressProxySpec) -> str:
        self._record("create_egress_proxy", spec)
        if spec.name in self.containers:
            raise ContainerError(f"egress proxy already exists: {spec.name}")
        self.egress_network_create(spec.egress_network, spec.engagement_id)
        container_id = f"fake-egress-{len(self.containers) + 1:04d}"
        self.containers[spec.name] = ContainerInfo(
            id=container_id,
            name=spec.name,
            image=spec.image,
            state="created",
            status="Created",
            labels={
                "haibox.managed": "true",
                "haibox.kind": "egress-proxy",
                "haibox.engagement": spec.engagement_id,
                "haibox.image": spec.image,
                "haibox.created-by": "haibox-platform",
            },
            network_mode=spec.network,
            networks=(spec.network,),
        )
        self.network_connect(spec.name, spec.egress_network)
        return container_id

    def create_vpn_gateway(self, spec: VpnGatewaySpec) -> str:
        self._record("create_vpn_gateway", spec)
        if spec.name in self.containers:
            raise ContainerError(f"VPN gateway already exists: {spec.name}")
        self.vpn_network_create(spec.network, spec.profile_name)
        container_id = f"fake-vpn-{len(self.containers) + 1:04d}"
        self.containers[spec.name] = ContainerInfo(
            id=container_id,
            name=spec.name,
            image=spec.image,
            state="created",
            status="Created",
            labels={
                "haibox.managed": "true",
                "haibox.kind": "vpn-gateway",
                "haibox.vpn": spec.profile_name,
                "haibox.image": spec.image,
                "haibox.created-by": "haibox-platform",
            },
        )
        return container_id

    def _container(self, name: str) -> ContainerInfo:
        # Docker accepts a container ID wherever it accepts a name, and the CLI
        # starts the ID that revalidation returned.
        for key, info in self.containers.items():
            if name in (key, info.id, info.name):
                return info
        raise ContainerError(f"container not found: {name}")

    def reverify_container(self, spec, *, scope_hash: str = "") -> str:
        self._record("reverify_container", spec, scope_hash)
        info = self._container(spec.name)
        return info.id

    def start_container(self, name: str) -> None:
        self._record("start_container", name)
        info = self._container(name)
        self.containers[info.name] = dataclasses.replace(
            info, state="running", status="Up"
        )

    def stop_container(self, name: str, timeout: int = 10) -> None:
        self._record("stop_container", name, timeout)
        info = self._container(name)
        self.containers[info.name] = dataclasses.replace(
            info, state="exited", status="Exited"
        )

    def restart_container(self, name: str) -> None:
        self._record("restart_container", name)
        info = self._container(name)
        self.containers[info.name] = dataclasses.replace(
            info, state="running", status="Up"
        )

    def remove_container(self, name: str, force: bool = False) -> None:
        self._record("remove_container", name, force)
        info = self._container(name)
        del self.containers[info.name]

    def inspect_container(self, name: str) -> ContainerInfo:
        self._record("inspect_container", name)
        return self._container(name)

    def inspect_container_optional(self, name: str) -> ContainerInfo | None:
        self._record("inspect_container_optional", name)
        return self.containers.get(name)

    def list_containers(self, all: bool = True) -> list[ContainerInfo]:
        self._record("list_containers", all)
        return list(self.containers.values())

    def container_stats(self, name: str) -> ContainerStats:
        self._record("container_stats", name)
        self._container(name)
        return ContainerStats(
            name=name,
            cpu_percent=1.5,
            memory_usage="10MiB",
            memory_limit="2GiB",
            memory_percent=0.5,
            network_io="1kB / 2kB",
            block_io="0B / 0B",
            pids=3,
        )

    def container_logs(self, name: str, tail: int = 200) -> str:
        self._record("container_logs", name, tail)
        self._container(name)
        return "fake log line\n"

    def exec_interactive(self, name: str, command: list[str]) -> int:
        self._record("exec_interactive", name, tuple(command))
        self._container(name)
        return 0

    def exec_capture(self, name: str, command: list[str], timeout: int | None = None) -> ExecResult:
        self._record("exec_capture", name, tuple(command), timeout)
        self._container(name)
        if self.exec_results:
            return self.exec_results.pop(0)
        return ExecResult(exit_code=0, stdout="", stderr="")

    def exec_detached(self, name: str, command: list[str], timeout: int | None = None) -> None:
        self._record("exec_detached", name, tuple(command), timeout)
        self._container(name)
        self.detached_commands.append(tuple(command))

    def exec_with_input(
        self,
        name: str,
        command: list[str],
        input_bytes: bytes,
        timeout: int | None = None,
    ) -> ExecResult:
        self._record("exec_with_input", name, tuple(command), timeout)
        self._container(name)
        self.written_inputs.append(input_bytes)
        if self.exec_results:
            return self.exec_results.pop(0)
        return ExecResult(exit_code=0, stdout="", stderr="")

    def exec_stream(self, name: str, command: list[str]) -> ExecStream:
        self._record("exec_stream", name, tuple(command))
        self._container(name)
        return ExecStream(
            stdin=io.BytesIO(),
            stdout=io.BytesIO(),
            close=lambda: None,
        )

    # ----------------------------------------------------------------- images
    def image_exists(self, ref: str) -> bool:
        self._record("image_exists", ref)
        return ref not in self.missing_images

    def image_inspect(self, ref: str) -> ImageInfo:
        self._record("image_inspect", ref)
        return ImageInfo(id="sha256:fake", tags=[ref], labels={})

    def build_image(
        self,
        tag: str,
        dockerfile: str,
        context: str,
        *,
        platform: str | None = None,
        no_cache: bool = False,
        labels: dict[str, str] | None = None,
        build_args: dict[str, str] | None = None,
        timeout: int | None = None,
    ) -> str:
        self._record(
            "build_image",
            tag,
            dockerfile,
            context,
            platform,
            no_cache,
            dict(labels or {}),
            dict(build_args or {}),
            timeout,
        )
        return self.build_output

    def run_ephemeral(
        self,
        image: str,
        command: list[str],
        *,
        timeout: int | None = None,
        network: str = "none",
        user: str = "65534:65534",
        env: dict[str, str] | None = None,
        entrypoint: str | None = None,
    ) -> ExecResult:
        self._record(
            "run_ephemeral",
            image,
            tuple(command),
            timeout,
            network,
            user,
            dict(env or {}),
            entrypoint,
        )
        return self.ephemeral_result


Handler = Callable[[list[str], dict[str, Any]], ProcessResult]


class _FakeProcess:
    """A process-like object with byte pipes for relay tests."""

    def __init__(self) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO()

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        return 0

    def terminate(self) -> None:
        return None

    def kill(self) -> None:
        return None


class ScriptedRunner:
    """CommandRunner with a caller-supplied response function."""

    def __init__(
        self,
        handler: Handler | None = None,
        *,
        which: str | None = "docker",
        interactive_code: int = 0,
    ) -> None:
        self.handler = handler or (lambda args, kwargs: ProcessResult(tuple(args), 0, "", ""))
        self.which_result = which
        self.interactive_code = interactive_code
        self.calls: list[list[str]] = []

    def run(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        capture: bool = True,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> ProcessResult:
        del timeout, capture, input_text, env
        self.calls.append([str(arg) for arg in args])
        return self.handler([str(arg) for arg in args], {})

    def interactive(self, args: list[str], *, env: dict[str, str] | None = None) -> int:
        del env
        self.calls.append([str(arg) for arg in args])
        return self.interactive_code

    def stream(self, args: list[str], *, env: dict[str, str] | None = None) -> ProcessStream:
        del env
        self.calls.append([str(arg) for arg in args])
        return ProcessStream(_FakeProcess())

    def which(self, program: str) -> str | None:
        del program
        return self.which_result


def process_ok(stdout: str = "") -> ProcessResult:
    return ProcessResult(args=(), returncode=0, stdout=stdout, stderr="")


def process_fail(stderr: str = "failed", returncode: int = 1) -> ProcessResult:
    return ProcessResult(args=(), returncode=returncode, stdout="", stderr=stderr)
