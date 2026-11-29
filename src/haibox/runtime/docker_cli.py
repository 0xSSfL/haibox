"""Docker CLI adapter.

The adapter never invokes a shell.  It passes an explicit Docker context or
host, checks managed labels before destructive operations, and verifies the
security shape of a container immediately after creation.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from typing import Any

from haibox.custom_tools import CUSTOM_TOOLS_CONTAINER_PATH
from haibox.errors import ContainerError, RuntimeFailure, ScopeError
from haibox.models import DockerSettings, NetworkProfile, Scope
from haibox.policy.nftables import NftablesPolicy
from haibox.policy.scope_rules import network_rules
from haibox.runtime.base import (
    ContainerInfo,
    ContainerStats,
    ExecResult,
    ExecStream,
    ImageInfo,
    NetworkInfo,
    parse_labels,
)
from haibox.runtime.egress_spec import PACKAGE_MOUNT, EgressProxySpec
from haibox.runtime.process import CommandRunner, ProcessResult, SubprocessRunner
from haibox.runtime.spec import ContainerSpec
from haibox.runtime.vpn_spec import VpnGatewaySpec
from haibox.scope import compute_scope_hash, load_scope
from haibox.utils.redact import redact_args, redact_text

_NAME_RE = re.compile(r"^haibox-[a-z0-9][a-z0-9-]{0,61}$")
_NETWORK_RE = re.compile(r"^haibox-[a-z0-9][a-z0-9-]{0,61}$")
_HEALTH_IN_STATUS = re.compile(
    r"\(((?:health: )?(?:healthy|unhealthy|starting))\)", re.I
)


def _optional_text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def _health_from_status(status: str) -> str:
    """Recover the health state Docker appends to the ``ps`` status text.

    ``docker ps --format '{{json .}}'`` has no health field, but the rendered
    status carries it: ``Up 2 minutes (healthy)``.  Only that wrapper is parsed,
    so a status without a probe stays empty.
    """

    match = _HEALTH_IN_STATUS.search(status)
    if match is None:
        return ""
    found = match.group(1).strip().lower()
    return "starting" if found == "health: starting" else found


def _duration_ns(value: str) -> int:
    """Convert an ``Ns``/``Nm``/``Nh`` duration to the nanoseconds Docker uses."""

    units = {"s": 1_000_000_000, "m": 60_000_000_000, "h": 3_600_000_000_000}
    try:
        return int(value[:-1]) * units[value[-1].lower()]
    except (KeyError, ValueError, IndexError):
        return -1


def _percent(value: Any) -> float:
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return 0.0


def _int(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _normalise_capabilities(values: list[Any]) -> list[str]:
    """Docker reports ``CAP_NET_RAW`` even when ``NET_RAW`` was requested."""

    return sorted(
        value if value.startswith("CAP_") else f"CAP_{value}"
        for value in (str(item) for item in values)
    )


class DockerCli:
    def __init__(
        self,
        settings: DockerSettings,
        *,
        network_profile: NetworkProfile = "isolated",
        runner: CommandRunner | None = None,
        on_command: Callable[[list[str]], None] | None = None,
    ) -> None:
        self.settings = settings
        self.network_profile = network_profile
        self.runner = runner or SubprocessRunner()
        self.on_command = on_command

    # --------------------------------------------------------------- plumbing
    @property
    def base_args(self) -> list[str]:
        args = ["docker"]
        if self.settings.host:
            args.extend(["--host", self.settings.host])
        elif self.settings.context:
            args.extend(["--context", self.settings.context])
        return args

    def _run(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        capture: bool = True,
        input_text: str | None = None,
    ) -> ProcessResult:
        full = [*self.base_args, *args]
        if self.on_command is not None:
            self.on_command(redact_args(full))
        return self.runner.run(
            full,
            timeout=self.settings.timeout_seconds if timeout is None else timeout,
            capture=capture,
            input_text=input_text,
        )

    def _check(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        input_text: str | None = None,
    ) -> ProcessResult:
        result = self._run(args, timeout=timeout, input_text=input_text)
        if not result.ok:
            detail = (result.stderr or result.stdout).strip()
            raise RuntimeFailure(
                f"docker command failed (exit {result.returncode}): {redact_text(detail)}"
            )
        return result

    def _inspect_raw(self, name: str) -> dict[str, Any]:
        result = self._run(["inspect", name])
        if not result.ok:
            detail = (result.stderr or result.stdout).strip()
            raise ContainerError(f"container not found or not inspectable: {name}: {detail}")
        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ContainerError(f"cannot parse docker inspect output for {name}") from exc
        if isinstance(raw, list):
            if not raw:
                raise ContainerError(f"docker inspect returned no data for {name}")
            raw = raw[0]
        if not isinstance(raw, dict):
            raise ContainerError(f"unexpected docker inspect output for {name}")
        return raw

    # ---------------------------------------------------------------- daemon
    def ensure_available(self) -> str:
        if self.runner.which("docker") is None:
            raise RuntimeFailure(
                "docker CLI not found; install Docker on the host and expose a "
                "named 'haibox' context"
            )
        if self.settings.context:
            context = self._run(["context", "inspect", self.settings.context])
            if not context.ok:
                raise RuntimeFailure(
                    f"Docker context {self.settings.context!r} is not available; "
                    "create it for the intended endpoint (see docs/host-docker-review.md)"
                )
        result = self._run(["version", "--format", "{{.Server.Version}}"])
        if not result.ok:
            detail = (result.stderr or result.stdout).strip()
            raise RuntimeFailure(f"Docker daemon is not reachable: {redact_text(detail)}")
        version = result.stdout.strip()
        if not version:
            raise RuntimeFailure("Docker daemon returned an empty version")
        return version

    # --------------------------------------------------------------- networks
    def network_exists(self, name: str) -> bool:
        if name == "none":
            return True
        result = self._run(["network", "inspect", name])
        return result.ok

    def network_inspect(self, name: str) -> NetworkInfo:
        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid network name: {name!r}")
        result = self._run(["network", "inspect", name])
        if not result.ok:
            raise ContainerError(f"network not found: {name}")
        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ContainerError(f"cannot parse network inspect output for {name}") from exc
        if isinstance(raw, list):
            if not raw:
                raise ContainerError(f"network inspect returned no data for {name}")
            raw = raw[0]
        if not isinstance(raw, dict):
            raise ContainerError(f"unexpected network inspect output for {name}")
        options = raw.get("Options")
        if not isinstance(options, dict):
            options = {}
        ipam = raw.get("IPAM")
        if not isinstance(ipam, dict):
            ipam = {}
        configs = ipam.get("Config")
        if not isinstance(configs, list):
            configs = []
        first = configs[0] if configs and isinstance(configs[0], dict) else {}
        return NetworkInfo(
            id=str(raw.get("Id", "")),
            name=str(raw.get("Name", name)),
            driver=str(raw.get("Driver", "")),
            internal=bool(raw.get("Internal", False)),
            labels=parse_labels(raw.get("Labels")),
            gateway_mode_ipv4=_optional_text(
                options.get("com.docker.network.bridge.gateway_mode_ipv4")
            ),
            gateway_mode_ipv6=_optional_text(
                options.get("com.docker.network.bridge.gateway_mode_ipv6")
            ),
            subnet=_optional_text(first.get("Subnet")),
            gateway=_optional_text(first.get("Gateway")),
        )

    def network_create(
        self,
        name: str,
        engagement_id: str,
        network_profile: NetworkProfile | None = None,
    ) -> None:
        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid network name: {name!r}")
        profile = network_profile or self.network_profile
        if self.network_exists(name):
            info = self._require_managed_network(
                name, engagement_id, network_profile=profile
            )
            self._require_network_profile(info, profile)
            return
        args = ["network", "create", "--driver", "bridge"]
        if profile in ("isolated", "scoped"):
            # Both profiles remove the runner's path off its own segment:
            # --internal leaves the host with no address on the bridge, so the
            # runner has no default route.  For ``scoped`` this is what makes an
            # out-of-scope destination unreachable by construction rather than
            # by rule evaluation (ADR-0012).
            args.extend(
                [
                    "--internal",
                    "--opt",
                    "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                    "--opt",
                    "com.docker.network.bridge.gateway_mode_ipv6=isolated",
                ]
            )
        args.extend(
            [
                "--label",
                "haibox.managed=true",
                "--label",
                f"haibox.engagement={engagement_id}",
                "--label",
                f"haibox.network-profile={profile}",
                "--label",
                "haibox.created-by=haibox-platform",
                name,
            ]
        )
        self._check(args)
        self._require_network_profile(self.network_inspect(name), profile)

    def ensure_network(
        self,
        name: str,
        engagement_id: str,
        network_profile: NetworkProfile | None = None,
    ) -> None:
        if name == "none":
            return
        self.network_create(name, engagement_id, network_profile)

    def egress_network_create(self, name: str, engagement_id: str) -> None:
        """Create the bridge that carries the egress proxy's default route.

        This network is intentionally not ``--internal``: the proxy needs a
        default route to reach an authorised target.  Engagement runners
        never attach to it, so it is the only path off the host that a
        scoped runner can use, and it is reachable only through the proxy,
        which enforces the scope.
        """

        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid egress network name: {name!r}")
        if self.network_exists(name):
            self._require_egress_network(name, engagement_id)
            return
        self._check(
            [
                "network",
                "create",
                "--driver",
                "bridge",
                "--label",
                "haibox.managed=true",
                "--label",
                "haibox.kind=egress-segment",
                "--label",
                f"haibox.engagement={engagement_id}",
                "--label",
                "haibox.created-by=haibox-platform",
                name,
            ]
        )

    def _require_egress_network(self, name: str, engagement_id: str) -> NetworkInfo:
        info = self.network_inspect(name)
        if not info.managed:
            raise ContainerError(
                f"refusing to use network {name!r}: missing haibox.managed=true label"
            )
        if info.labels.get("haibox.kind") != "egress-segment":
            raise ContainerError(f"refusing network {name!r}: it is not an egress segment")
        if info.labels.get("haibox.engagement") != engagement_id:
            raise ContainerError(
                f"refusing to use network {name!r}: it belongs to another engagement"
            )
        if info.internal:
            raise ContainerError(
                f"refusing network {name!r}: an egress segment must have a default route"
            )
        return info

    def egress_network_remove(self, name: str, engagement_id: str) -> None:
        self._require_egress_network(name, engagement_id)
        self._check(["network", "rm", name])

    def network_connect(self, container: str, network: str) -> None:
        """Attach a container to another managed network.

        Only the egress proxy uses this: the runner never joins a segment
        that carries a default route.
        """

        self._require_managed_container(container)
        info = self.network_inspect(network)
        if not info.managed:
            raise ContainerError(
                f"refusing to connect to network {network!r}: missing haibox.managed=true label"
            )
        self._check(["network", "connect", network, container])

    def vpn_network_create(self, name: str, vpn_name: str) -> None:
        """Create a labelled bridge with egress for the trusted VPN gateway.

        This network is intentionally not ``--internal`` because the gateway
        must reach the VPN endpoint. Engagement runners never attach to it.
        """

        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid VPN network name: {name!r}")
        if self.network_exists(name):
            self._require_vpn_network(name, vpn_name)
            return
        self._check(
            [
                "network",
                "create",
                "--driver",
                "bridge",
                "--label",
                "haibox.managed=true",
                "--label",
                "haibox.kind=vpn-network",
                "--label",
                f"haibox.vpn={vpn_name}",
                "--label",
                "haibox.created-by=haibox-platform",
                name,
            ]
        )

    def _require_vpn_network(self, name: str, vpn_name: str) -> NetworkInfo:
        info = self.network_inspect(name)
        if not info.managed:
            raise ContainerError(
                f"refusing to use network {name!r}: missing haibox.managed=true label"
            )
        if info.labels.get("haibox.kind") != "vpn-network":
            raise ContainerError(f"refusing network {name!r}: it is not a VPN network")
        if info.labels.get("haibox.vpn") != vpn_name:
            raise ContainerError(
                f"refusing network {name!r}: it belongs to another VPN profile"
            )
        if info.internal:
            raise ContainerError(
                f"refusing network {name!r}: a VPN gateway network must have egress"
            )
        return info

    def vpn_network_remove(self, name: str, vpn_name: str) -> None:
        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid VPN network name: {name!r}")
        self._require_vpn_network(name, vpn_name)
        self._check(["network", "rm", name])

    def _require_managed_network(
        self,
        name: str,
        engagement_id: str | None = None,
        network_profile: NetworkProfile | None = None,
    ) -> NetworkInfo:
        info = self.network_inspect(name)
        if not info.managed:
            raise ContainerError(
                f"refusing to use network {name!r}: missing haibox.managed=true label"
            )
        if engagement_id and info.labels.get("haibox.engagement") != engagement_id:
            raise ContainerError(
                f"refusing to use network {name!r}: it belongs to another engagement"
            )
        profile = network_profile or self.network_profile
        if profile == "isolated" and not info.internal:
            raise ContainerError(f"refusing network {name!r}: it is not internal")
        return info

    def _require_network_profile(
        self, info: NetworkInfo, network_profile: NetworkProfile | None = None
    ) -> None:
        profile = network_profile or self.network_profile
        if profile == "scoped" and info.labels.get("haibox.network-profile") != "scoped":
            raise ContainerError(
                f"refusing network {info.name!r}: missing haibox.network-profile=scoped label"
            )
        # Both profiles are held to the same shape: an internal bridge with
        # Docker's isolated gateway mode, so the host has no address on it and a
        # runner has no default route.  For ``scoped`` this is what makes an
        # out-of-scope destination unreachable by construction rather than by
        # rule evaluation (ADR-0012).
        if not info.internal:
            raise ContainerError(
                f"refusing network {info.name!r}: it is not an internal network, so a "
                "runner would have a default route to the host. The legacy 'internal' "
                "profile has been removed because it exposed the host gateway to runners"
            )
        if info.gateway_mode_ipv4 != "isolated" or info.gateway_mode_ipv6 != "isolated":
            raise ContainerError(
                f"refusing network {info.name!r}: it does not use Docker's "
                "isolated gateway profile; remove and recreate it"
            )
        if info.gateway:
            raise ContainerError(
                f"refusing network {info.name!r}: it still has a host gateway "
                f"address ({info.gateway})"
            )

    def network_remove(
        self, name: str, network_profile: NetworkProfile | None = None
    ) -> None:
        if not _NETWORK_RE.fullmatch(name):
            raise ContainerError(f"invalid network name: {name!r}")
        info = self.network_inspect(name)
        # The network label records the profile used at creation, so cleanup
        # does not depend on the current global configuration.
        label_profile = info.labels.get("haibox.network-profile")
        profile: NetworkProfile
        if network_profile is not None:
            profile = network_profile
        elif label_profile == "scoped":
            profile = "scoped"
        elif label_profile == "isolated":
            profile = "isolated"
        else:
            profile = self.network_profile
        self._require_managed_network(name, network_profile=profile)
        engagement_id = info.labels.get("haibox.engagement")
        # Remove the policy before the network: if nftables cleanup fails, the
        # network is left in place so the operator can retry instead of
        # silently losing the error.
        if engagement_id and profile == "scoped":
            self.remove_policy(engagement_id)
        self._check(["network", "rm", name])

    # ------------------------------------------------------------------ policy
    def apply_policy(self, scope: Scope, bridge: str, engagement_id: str) -> None:
        policy = NftablesPolicy(scope=scope, bridge=bridge, engagement_id=engagement_id)
        policy.apply(self.runner)

    def verify_policy(self, scope: Scope, bridge: str, engagement_id: str) -> None:
        """Read the engagement table back and check that it is in force.

        The scope is required: verification checks that the applied allowlist
        matches the scope, not merely that some table exists.  Passing an empty
        scope here would either accept a policy that allows everything or
        reject the allowlist rules the real scope produced.
        """

        policy = NftablesPolicy(scope=scope, bridge=bridge, engagement_id=engagement_id)
        policy.verify(self.runner)

    def remove_policy(self, engagement_id: str) -> None:
        policy = NftablesPolicy(scope=Scope(), bridge="br-stub", engagement_id=engagement_id)
        policy.remove(self.runner)

    # -------------------------------------------------------------- containers
    def _require_managed_container(
        self, name: str, engagement_id: str | None = None
    ) -> ContainerInfo:
        info = self.inspect_container(name)
        if not info.managed:
            raise ContainerError(
                f"refusing to operate on container {name!r}: missing haibox.managed=true label"
            )
        if engagement_id and info.engagement != engagement_id:
            raise ContainerError(
                f"refusing to operate on container {name!r}: it belongs to another engagement"
            )
        return info

    def create_container(self, spec: ContainerSpec, *, scope_hash: str = "") -> str:
        if self.inspect_container_optional(spec.name) is not None:
            raise ContainerError(f"container already exists: {spec.name}")
        engagement_id = spec.labels["haibox.engagement"]
        # The engagement snapshot is authoritative: never widen an existing
        # engagement just because the global config now says ``scoped`` (or
        # vice versa).  A ``none`` network never reaches the bridge path, so
        # the profile only needs to distinguish isolated from scoped here.
        network_profile: NetworkProfile = (
            "isolated" if spec.network_profile == "none" else spec.network_profile
        )
        scoped_scope = (
            self._scoped_scope(spec, scope_hash)
            if network_profile == "scoped" and spec.network != "none"
            else None
        )
        # The network is created (or reused) first, because the enforcement
        # check needs to inspect it.  Creation itself validates the profile
        # shape, so a wrong existing network is refused either way.
        self.ensure_network(spec.network, engagement_id, network_profile)
        if scoped_scope is not None:
            self._require_scoped_enforcement(spec, engagement_id, scoped_scope)
        result = self._check(spec.to_create_args(), timeout=max(self.settings.timeout_seconds, 120))
        container_id = result.stdout.strip()
        try:
            self._verify_created_container(spec)
        except Exception:
            # Never leave a container whose shape we could not verify. Remove
            # anonymous volumes too: an image-declared VOLUME can create one
            # before verification runs.
            self._run(["rm", "--force", "--volumes", spec.name])
            raise
        return container_id

    @staticmethod
    def _scoped_scope(spec: ContainerSpec, scope_hash: str = "") -> Scope:
        """Load the scope and refuse one the network layer cannot enforce.

        A host name is resolved at scan time, so an address-based policy cannot
        enforce it.  Refusing here means a ``scoped`` engagement with a name in
        its scope fails before a network, let alone a container, exists — the
        operator never gets a runner that enforces nothing while the scope file
        reads as fully authorized.
        """

        scope = load_scope(spec.scope_file)
        if scope_hash and compute_scope_hash(scope) != scope_hash:
            raise ScopeError(
                "the scope file changed after it was validated; refusing to "
                "apply a policy for a scope the engagement did not attest"
            )
        network_rules(scope, reject_hostnames=True)
        return scope

    def _require_scoped_enforcement(
        self, spec: ContainerSpec, engagement_id: str, scope: Scope
    ) -> None:
        """Refuse to create a scoped runner unless the boundary is in force.

        A scoped runner has no default route, so the block is structural. These
        checks cover what the routing does not: the network really has the
        isolated shape, and the host-bound path is closed by a policy that
        loaded and verified.
        """

        net_info = self.network_inspect(spec.network)
        self._require_network_profile(net_info, "scoped")

        # The host-bound path must be closed and verified: traffic from the
        # runner bridge addressed to the host never reaches the forward hook, so
        # the input rule is the only thing protecting host services, Docker's
        # embedded DNS and the metadata address.
        bridge = net_info.bridge_interface
        if bridge is None:
            raise ContainerError(
                f"refusing to create a scoped runner: network {spec.network!r} "
                "does not expose a bridge interface, so the nftables policy "
                "cannot be applied"
            )
        self.apply_policy(scope, bridge, engagement_id)
        self.verify_policy(scope, bridge, engagement_id)

    def create_vpn_gateway(self, spec: VpnGatewaySpec) -> str:
        if self.inspect_container_optional(spec.name) is not None:
            raise ContainerError(f"VPN gateway already exists: {spec.name}")
        self.vpn_network_create(spec.network, spec.profile_name)
        result = self._check(spec.to_create_args(), timeout=max(self.settings.timeout_seconds, 120))
        try:
            self._verify_created_vpn_gateway(spec)
        except Exception:
            self._run(["rm", "--force", "--volumes", spec.name])
            raise
        return result.stdout.strip()

    def create_egress_proxy(self, spec: EgressProxySpec) -> str:
        """Create the egress proxy and attach it to the egress segment.

        The proxy is created on the engagement network — the same internal
        segment the runner is on — and only then connected to the segment
        that carries a default route.  The order matters: the engagement
        network is internal, so it never contributes a default route, and the
        proxy's route off the host therefore comes from the egress segment
        alone.
        """

        if self.inspect_container_optional(spec.name) is not None:
            raise ContainerError(f"egress proxy already exists: {spec.name}")
        self.egress_network_create(spec.egress_network, spec.engagement_id)
        result = self._check(spec.to_create_args(), timeout=max(self.settings.timeout_seconds, 120))
        try:
            self.network_connect(spec.name, spec.egress_network)
            self._verify_created_egress_proxy(spec)
        except Exception:
            self._run(["rm", "--force", "--volumes", spec.name])
            raise
        return result.stdout.strip()

    def inspect_container_optional(self, name: str) -> ContainerInfo | None:
        result = self._run(["inspect", name])
        if not result.ok:
            return None
        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ContainerError(f"cannot parse docker inspect output for {name}") from exc
        if isinstance(raw, list):
            if not raw:
                return None
            raw = raw[0]
        if not isinstance(raw, dict):
            raise ContainerError(f"unexpected docker inspect output for {name}")
        return self._parse_container(raw)

    def inspect_container(self, name: str) -> ContainerInfo:
        return self._parse_container(self._inspect_raw(name))

    def _parse_container(self, raw: dict[str, Any]) -> ContainerInfo:
        state_raw = raw.get("State")
        state: dict[str, Any] = state_raw if isinstance(state_raw, dict) else {}
        config_raw = raw.get("Config")
        config: dict[str, Any] = config_raw if isinstance(config_raw, dict) else {}
        host_raw = raw.get("HostConfig")
        host: dict[str, Any] = host_raw if isinstance(host_raw, dict) else {}
        network_raw = raw.get("NetworkSettings")
        network: dict[str, Any] = network_raw if isinstance(network_raw, dict) else {}
        networks_raw = network.get("Networks")
        networks = (
            tuple(sorted(str(name) for name in networks_raw))
            if isinstance(networks_raw, dict)
            else ()
        )
        network_ids = (
            tuple(
                sorted(
                    (str(name), str(entry.get("NetworkID", "")))
                    for name, entry in networks_raw.items()
                    if isinstance(entry, dict)
                )
            )
            if isinstance(networks_raw, dict)
            else ()
        )
        return ContainerInfo(
            id=str(raw.get("Id", "")),
            name=str(raw.get("Name", "")).lstrip("/"),
            image=str(config.get("Image", "")),
            state=str(state.get("Status", "")),
            status=str(state.get("Status", "")),
            labels=parse_labels(config.get("Labels")),
            created=str(raw.get("Created", "")),
            network_mode=str(host.get("NetworkMode", "")),
            networks=networks,
            network_ids=network_ids,
            started_at=str(state.get("StartedAt", "")),
            health=str((state.get("Health") or {}).get("Status", ""))
            if isinstance(state.get("Health"), dict)
            else "",
        )

    def _verify_created_container(self, spec: ContainerSpec) -> None:
        raw = self._inspect_raw(spec.name)
        host_raw = raw.get("HostConfig")
        host: dict[str, Any] = host_raw if isinstance(host_raw, dict) else {}
        config_raw = raw.get("Config")
        config: dict[str, Any] = config_raw if isinstance(config_raw, dict) else {}
        mounts_raw = raw.get("Mounts")
        mounts: list[Any] = mounts_raw if isinstance(mounts_raw, list) else []
        container_id = str(raw.get("Id", ""))
        problems: list[str] = []

        # Docker itself bind-mounts these files from the container state
        # directory.  They are expected and are not user-controlled mounts.
        docker_managed_binds = {"/etc/resolv.conf", "/etc/hostname", "/etc/hosts"}
        docker_managed_tmpfs = {"/dev/shm", "/dev/mqueue"}

        def expect(condition: bool, message: str) -> None:
            if not condition:
                problems.append(message)

        expect(host.get("Privileged") is False, "container is privileged")
        expect(host.get("ReadonlyRootfs") is True, "root filesystem is not read-only")
        expect(host.get("NetworkMode") == spec.network, "network mode was changed")
        expect(host.get("PidMode") in ("", "private"), "host PID namespace is enabled")
        expect(host.get("IpcMode") in ("", "private"), "host IPC namespace is enabled")
        expect(not host.get("Devices"), "devices were passed through")
        expect(not host.get("Binds"), "legacy bind mounts were used")
        expect(not host.get("PortBindings"), "ports were published")
        expect(
            str(host.get("RestartPolicy", {}).get("Name", "no")) == "no",
            "restart policy is not 'no'",
        )
        expect(host.get("AutoRemove") is False, "auto-remove is enabled")
        expect(host.get("CapDrop") == ["ALL"], "capabilities were not dropped")
        expect(
            _normalise_capabilities(host.get("CapAdd") or [])
            == _normalise_capabilities(spec.capabilities),
            "capability allowlist does not match the specification",
        )
        security_opt = host.get("SecurityOpt") or []
        expect(
            any(str(item).startswith("no-new-privileges") for item in security_opt),
            "no-new-privileges is missing",
        )
        expect(config.get("User") == f"{spec.uid}:{spec.gid}", "container user was changed")
        health_raw = config.get("Healthcheck")
        health: dict[str, Any] = health_raw if isinstance(health_raw, dict) else {}
        if spec.healthcheck is None:
            expect(not health.get("Test"), "a healthcheck was added")
        else:
            test = health.get("Test") or []
            expect(
                list(test[:1]) == ["CMD-SHELL"]
                and len(test) > 1
                and str(test[1]) == spec.healthcheck.command,
                "healthcheck command was changed",
            )
            expect(
                health.get("Interval") == _duration_ns(spec.healthcheck.interval),
                "healthcheck interval was changed",
            )
            expect(
                health.get("Timeout") == _duration_ns(spec.healthcheck.timeout),
                "healthcheck timeout was changed",
            )
            expect(
                health.get("Retries") == spec.healthcheck.retries,
                "healthcheck retries were changed",
            )
            expect(
                health.get("StartPeriod") == _duration_ns(spec.healthcheck.start_period),
                "healthcheck start period was changed",
            )
        expect(str(raw.get("Name", "")).lstrip("/") == spec.name, "container name was changed")
        expect(config.get("Image") == spec.image, "container image was changed")
        # No storage option is set: the workspace is a bind mount, so the
        # daemon's writable-layer quota cannot bound it.  A storage option
        # appearing here would mean a shape change HAIBOX never asked for.
        storage_opt = host.get("StorageOpt") or {}
        expect(not storage_opt.get("size"), "an unexpected storage quota was added")
        tmpfs_raw = host.get("Tmpfs")
        tmpfs: dict[str, Any] = tmpfs_raw if isinstance(tmpfs_raw, dict) else {}
        expect("/tmp" in tmpfs and "/run" in tmpfs, "expected tmpfs mounts are missing")

        destinations: set[str] = set()
        for mount in mounts:
            if not isinstance(mount, dict):
                continue
            destination = str(mount.get("Destination", ""))
            destinations.add(destination)
            if destination == "/workspace":
                expect(
                    str(mount.get("Source", "")) == str(spec.workspace),
                    "workspace source changed",
                )
                expect(bool(mount.get("RW")) is True, "workspace is not writable")
            elif destination == "/etc/haibox/scope.json":
                expect(
                    str(mount.get("Source", "")) == str(spec.scope_file),
                    "scope file source changed",
                )
                expect(bool(mount.get("RW")) is False, "scope file is not read-only")
            elif destination == CUSTOM_TOOLS_CONTAINER_PATH:
                expect(
                    spec.custom_tools is not None,
                    "custom tools were mounted without a specification",
                )
                expect(
                    str(mount.get("Source", "")) == str(spec.custom_tools),
                    "custom tools source changed",
                )
                expect(bool(mount.get("RW")) is False, "custom tools are not read-only")
            elif destination in ("/tmp", "/run"):
                expect(str(mount.get("Type", "")) == "tmpfs", f"{destination} is not tmpfs")
            elif destination in docker_managed_binds:
                expect(
                    str(mount.get("Type", "")) == "bind",
                    f"{destination} is not a Docker-managed bind mount",
                )
                source = str(mount.get("Source", ""))
                expect(
                    bool(container_id) and f"/containers/{container_id}" in source,
                    f"{destination} does not come from this container's state directory",
                )
            elif destination in docker_managed_tmpfs:
                expect(
                    str(mount.get("Type", "")) == "tmpfs",
                    f"{destination} is not a tmpfs mount",
                )
            elif str(mount.get("Type", "")) == "volume":
                problems.append(
                    f"image declares a writable volume at {destination}; "
                    "use an image without VOLUME or add an explicit reviewed policy"
                )
            else:
                problems.append(f"unexpected mount destination: {destination}")
        expect("/workspace" in destinations, "workspace mount is missing")
        expect("/etc/haibox/scope.json" in destinations, "scope mount is missing")
        if spec.custom_tools is not None:
            expect(
                CUSTOM_TOOLS_CONTAINER_PATH in destinations,
                "custom tools mount is missing",
            )
        else:
            expect(
                CUSTOM_TOOLS_CONTAINER_PATH not in destinations,
                "custom tools were mounted without a specification",
            )

        if problems:
            raise ContainerError(
                "created container failed the security verification: " + "; ".join(problems)
            )

    def _verify_created_egress_proxy(self, spec: EgressProxySpec) -> None:
        """Refuse a proxy whose shape is not the one that was specified."""

        raw = self._inspect_raw(spec.name)
        host_raw = raw.get("HostConfig")
        host: dict[str, Any] = host_raw if isinstance(host_raw, dict) else {}
        config_raw = raw.get("Config")
        config: dict[str, Any] = config_raw if isinstance(config_raw, dict) else {}
        mounts_raw = raw.get("Mounts")
        mounts: list[Any] = mounts_raw if isinstance(mounts_raw, list) else []
        network_raw = raw.get("NetworkSettings")
        network: dict[str, Any] = network_raw if isinstance(network_raw, dict) else {}
        networks_raw = network.get("Networks")
        networks = (
            {str(key) for key in networks_raw} if isinstance(networks_raw, dict) else set()
        )
        container_id = str(raw.get("Id", ""))
        problems: list[str] = []

        docker_managed_binds = {"/etc/resolv.conf", "/etc/hostname", "/etc/hosts"}
        docker_managed_tmpfs = {"/dev/shm", "/dev/mqueue"}

        def expect(condition: bool, message: str) -> None:
            if not condition:
                problems.append(message)

        expect(host.get("Privileged") is False, "proxy is privileged")
        expect(host.get("ReadonlyRootfs") is True, "proxy root filesystem is not read-only")
        expect(host.get("PidMode") in ("", "private"), "host PID namespace is enabled")
        expect(host.get("IpcMode") in ("", "private"), "host IPC namespace is enabled")
        expect(not host.get("Devices"), "devices were passed through")
        expect(not host.get("Binds"), "legacy bind mounts were used")
        expect(not host.get("PortBindings"), "ports were published")
        expect(host.get("CapDrop") == ["ALL"], "capabilities were not dropped")
        expect(not host.get("CapAdd"), "capabilities were added to the proxy")
        security_opt = host.get("SecurityOpt") or []
        expect(
            any(str(item).startswith("no-new-privileges") for item in security_opt),
            "no-new-privileges is missing",
        )
        expect(config.get("User") == f"{spec.uid}:{spec.gid}", "proxy user was changed")
        expect(str(raw.get("Name", "")).lstrip("/") == spec.name, "proxy name was changed")
        expect(config.get("Image") == spec.image, "proxy image was changed")
        expect(
            str(host.get("RestartPolicy", {}).get("Name", "no")) == "no",
            "restart policy is not 'no'",
        )
        expect(spec.network in networks, "the proxy is not on the engagement network")
        expect(spec.egress_network in networks, "the proxy is not on the egress segment")

        destinations: set[str] = set()
        for mount in mounts:
            if not isinstance(mount, dict):
                continue
            destination = str(mount.get("Destination", ""))
            destinations.add(destination)
            if destination == "/etc/haibox/scope.json":
                expect(
                    str(mount.get("Source", "")) == str(spec.scope_file),
                    "scope file source changed",
                )
                expect(bool(mount.get("RW")) is False, "scope file is not read-only")
            elif destination == f"{PACKAGE_MOUNT}/haibox":
                expect(
                    str(mount.get("Source", "")) == str(spec.package_root),
                    "package source changed",
                )
                expect(bool(mount.get("RW")) is False, "the package mount is not read-only")
            elif destination == "/tmp":
                expect(str(mount.get("Type", "")) == "tmpfs", "/tmp is not tmpfs")
            elif destination in docker_managed_binds:
                source = str(mount.get("Source", ""))
                expect(
                    bool(container_id) and f"/containers/{container_id}" in source,
                    f"{destination} does not come from this container's state directory",
                )
            elif destination in docker_managed_tmpfs:
                expect(
                    str(mount.get("Type", "")) == "tmpfs",
                    f"{destination} is not a tmpfs mount",
                )
            else:
                problems.append(f"unexpected mount destination: {destination}")

        if problems:
            raise ContainerError(
                "created egress proxy failed the security verification: " + "; ".join(problems)
            )

    def _verify_created_vpn_gateway(self, spec: VpnGatewaySpec) -> None:
        raw = self._inspect_raw(spec.name)
        host_raw = raw.get("HostConfig")
        host: dict[str, Any] = host_raw if isinstance(host_raw, dict) else {}
        config_raw = raw.get("Config")
        config: dict[str, Any] = config_raw if isinstance(config_raw, dict) else {}
        mounts_raw = raw.get("Mounts")
        mounts: list[Any] = mounts_raw if isinstance(mounts_raw, list) else []
        container_id = str(raw.get("Id", ""))
        problems: list[str] = []

        def expect(condition: bool, message: str) -> None:
            if not condition:
                problems.append(message)

        expect(host.get("Privileged") is False, "gateway is privileged")
        expect(host.get("ReadonlyRootfs") is True, "gateway root filesystem is not read-only")
        expect(host.get("NetworkMode") == spec.network, "gateway network mode was changed")
        expect(host.get("PidMode") in ("", "private"), "gateway uses the host PID namespace")
        expect(host.get("IpcMode") in ("", "private"), "gateway uses the host IPC namespace")
        expect(not host.get("Binds"), "gateway uses legacy bind mounts")
        expect(not host.get("PortBindings"), "gateway publishes ports")
        expect(
            str(host.get("RestartPolicy", {}).get("Name", "no")) == "no",
            "gateway restart policy is not 'no'",
        )
        expect(host.get("AutoRemove") is False, "gateway auto-remove is enabled")
        expect(host.get("CapDrop") == ["ALL"], "gateway did not drop capabilities")
        expect(
            _normalise_capabilities(host.get("CapAdd") or []) == ["CAP_NET_ADMIN"],
            "gateway capability allowlist is not exactly NET_ADMIN",
        )
        security_opt = host.get("SecurityOpt") or []
        expect(
            any(str(item).startswith("no-new-privileges") for item in security_opt),
            "gateway no-new-privileges is missing",
        )
        expect(config.get("User") == "0:0", "gateway user was changed")
        expect(str(raw.get("Name", "")).lstrip("/") == spec.name, "gateway name was changed")
        expect(config.get("Image") == spec.image, "gateway image was changed")
        devices_raw = host.get("Devices")
        devices: list[Any] = devices_raw if isinstance(devices_raw, list) else []
        expect(
            len(devices) == 1
            and isinstance(devices[0], dict)
            and devices[0].get("PathOnHost") == "/dev/net/tun"
            and devices[0].get("PathInContainer") == "/dev/net/tun",
            "gateway must receive exactly /dev/net/tun",
        )
        tmpfs_raw = host.get("Tmpfs")
        tmpfs: dict[str, Any] = tmpfs_raw if isinstance(tmpfs_raw, dict) else {}
        expect("/tmp" in tmpfs and "/run" in tmpfs, "gateway tmpfs mounts are missing")

        destinations: set[str] = set()
        for mount in mounts:
            if not isinstance(mount, dict):
                continue
            destination = str(mount.get("Destination", ""))
            destinations.add(destination)
            if destination == "/config/vpn.conf":
                expect(str(mount.get("Type", "")) == "bind", "VPN config is not a bind mount")
                expect(
                    str(mount.get("Source", "")) == str(spec.config_file),
                    "VPN config source changed",
                )
                expect(bool(mount.get("RW")) is False, "VPN config is not read-only")
            elif destination in ("/tmp", "/run"):
                expect(str(mount.get("Type", "")) == "tmpfs", f"{destination} is not tmpfs")
            elif destination in {"/etc/resolv.conf", "/etc/hostname", "/etc/hosts"}:
                source = str(mount.get("Source", ""))
                expect(
                    bool(container_id) and f"/containers/{container_id}" in source,
                    f"{destination} does not come from this container's state directory",
                )
            elif destination in {"/dev/shm", "/dev/mqueue"}:
                expect(
                    str(mount.get("Type", "")) == "tmpfs",
                    f"{destination} is not a tmpfs mount",
                )
            elif str(mount.get("Type", "")) == "volume":
                problems.append(
                    f"gateway image declares a writable volume at {destination}; "
                    "use an image without VOLUME"
                )
            else:
                problems.append(f"unexpected gateway mount destination: {destination}")
        expect("/config/vpn.conf" in destinations, "VPN config mount is missing")

        if problems:
            raise ContainerError(
                "created VPN gateway failed the security verification: "
                + "; ".join(problems)
            )

    def reverify_container(self, spec: ContainerSpec, *, scope_hash: str = "") -> str:
        """Re-run the checks for an existing runner and return its ID.

        Creation is not the last moment a scope can change: `scope edit` plus
        `scope bind` can bind a narrower scope while a runner is stopped, and
        starting it again would otherwise run under the old policy. The caller
        starts the returned ID, so a name re-pointed in between cannot make this
        verification describe one container and the start act on another.
        """

        engagement_id = spec.labels["haibox.engagement"]
        # Verify the container before re-applying policy: a foreign, unmanaged,
        # or missing container must never cause nftables writes.
        if self.inspect_container_optional(spec.name) is None:
            raise ContainerError(f"container {spec.name!r} does not exist")
        info = self._require_managed_container(spec.name, engagement_id)
        # The mode check applies to every profile, including `none`: a container
        # in `container:<id>` mode reports an empty network map, which would
        # otherwise look like the VLAN-less `none` case while sharing another
        # container's namespace.
        if info.network_mode != spec.network:
            raise ContainerError(
                f"refusing to start {spec.name!r}: its network mode is "
                f"{info.network_mode!r}, expected {spec.network!r}"
            )
        # Docker may report the `none` network as a named entry; anything else
        # is an attachment, and an extra attachment is another way out.
        expected = ("none",) if spec.network == "none" else (spec.network,)
        if tuple(sorted(info.networks)) not in ((), tuple(sorted(expected))):
            raise ContainerError(
                f"refusing to start {spec.name!r}: it is attached to "
                f"{list(info.networks) or 'no network'}, expected "
                f"{list(expected) or 'no network'}"
            )
        if spec.network_profile != "scoped" or spec.network == "none":
            return info.id
        if not scope_hash:
            raise ScopeError(
                "revalidating a scoped runner requires the hash of the scope "
                "that was already validated"
            )
        network = self.network_inspect(spec.network)
        self._require_network_profile(network, "scoped")
        # The container's attachment records the network ID it is on. Comparing
        # it with the network resolved by name refuses a bridge that was
        # re-created (same name, new ID) since the container was attached.
        pinned = dict(info.network_ids).get(spec.network, "")
        if pinned and network.id and pinned != network.id:
            raise ContainerError(
                f"refusing to start {spec.name!r}: it is attached to network "
                f"{pinned!r}, but {spec.network!r} now resolves to {network.id!r}"
            )
        scope = self._scoped_scope(spec, scope_hash)
        self._require_scoped_enforcement(spec, engagement_id, scope)
        return info.id

    def start_container(self, name: str) -> None:
        self._require_managed_container(name)
        self._check(["start", name])

    def stop_container(self, name: str, timeout: int = 10) -> None:
        self._require_managed_container(name)
        self._check(["stop", "--time", str(timeout), name], timeout=timeout + 30)

    def restart_container(self, name: str) -> None:
        self._require_managed_container(name)
        self._check(["restart", name])

    def remove_container(self, name: str, force: bool = False) -> None:
        self._require_managed_container(name)
        args = ["rm"]
        if force:
            args.append("--force")
        # We never create named volumes. Removing anonymous volumes prevents
        # image-declared VOLUME metadata from leaking storage on every run.
        args.append("--volumes")
        args.append(name)
        self._check(args, timeout=max(self.settings.timeout_seconds, 120))

    def list_containers(self, all: bool = True) -> list[ContainerInfo]:
        args = ["ps", "--filter", "label=haibox.managed=true", "--format", "{{json .}}"]
        if all:
            args.insert(1, "--all")
        result = self._check(args)
        containers: list[ContainerInfo] = []
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            status = str(raw.get("Status", ""))
            containers.append(
                ContainerInfo(
                    id=str(raw.get("ID", "")),
                    name=str(raw.get("Names", "")),
                    image=str(raw.get("Image", "")),
                    state=str(raw.get("State", "")),
                    status=status,
                    health=_health_from_status(status),
                    labels=parse_labels(raw.get("Labels")),
                    created=str(raw.get("CreatedAt", "")),
                )
            )
        return containers

    def container_stats(self, name: str) -> ContainerStats:
        """Return one read-only stats sample; never mutates the container."""

        result = self._check(
            ["stats", "--no-stream", "--format", "{{json .}}", name],
            timeout=self.settings.timeout_seconds,
        )
        try:
            raw = json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            raise ContainerError(f"cannot parse docker stats output for {name}") from exc
        if not isinstance(raw, dict):
            raise ContainerError(f"unexpected docker stats output for {name}")
        return ContainerStats(
            name=str(raw.get("Name", name)),
            cpu_percent=_percent(raw.get("CPUPerc")),
            memory_usage=str(raw.get("MemUsage", "")).split("/")[0].strip(),
            memory_limit=str(raw.get("MemUsage", "")).partition("/")[2].strip(),
            memory_percent=_percent(raw.get("MemPerc")),
            network_io=str(raw.get("NetIO", "")),
            block_io=str(raw.get("BlockIO", "")),
            pids=_int(raw.get("PIDs")),
        )

    def container_logs(self, name: str, tail: int = 200) -> str:
        if tail <= 0:
            raise ContainerError("tail must be positive")
        self._require_managed_container(name)
        result = self._run(["logs", "--tail", str(tail), name])
        if not result.ok:
            detail = redact_text((result.stderr or result.stdout).strip())
            raise ContainerError(f"cannot read logs for {name}: {detail}")
        return result.stdout + result.stderr

    def exec_interactive(self, name: str, command: list[str]) -> int:
        info = self._require_managed_container(name)
        if not info.running:
            raise ContainerError(f"container is not running: {name}")
        if not command:
            raise ContainerError("exec command must not be empty")
        full = [*self.base_args, "exec", "--interactive", "--tty", name, *command]
        if self.on_command is not None:
            self.on_command(redact_args(full))
        return self.runner.interactive(full)

    def exec_capture(
        self, name: str, command: list[str], timeout: int | None = None
    ) -> ExecResult:
        info = self._require_managed_container(name)
        if not info.running:
            raise ContainerError(f"container is not running: {name}")
        if not command:
            raise ContainerError("exec command must not be empty")
        result = self._run(["exec", name, *command], timeout=timeout)
        return ExecResult(
            exit_code=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    def exec_detached(
        self, name: str, command: list[str], timeout: int | None = None
    ) -> None:
        """Start a command in the background inside the container."""

        info = self._require_managed_container(name)
        if not info.running:
            raise ContainerError(f"container is not running: {name}")
        if not command:
            raise ContainerError("exec command must not be empty")
        result = self._run(["exec", "--detach", name, *command], timeout=timeout)
        if not result.ok:
            detail = (result.stderr or result.stdout).strip()[:400]
            raise ContainerError(f"cannot start a detached command in {name}: {detail}")

    def exec_with_input(
        self,
        name: str,
        command: list[str],
        input_bytes: bytes,
        timeout: int | None = None,
    ) -> ExecResult:
        """Run a command in the container and write bytes to its standard input."""

        info = self._require_managed_container(name)
        if not info.running:
            raise ContainerError(f"container is not running: {name}")
        if not command:
            raise ContainerError("exec command must not be empty")
        full = [*self.base_args, "exec", "--interactive", name, *command]
        if self.on_command is not None:
            self.on_command(redact_args(full))
        limit = self.settings.timeout_seconds if timeout is None else timeout
        try:
            completed = subprocess.run(  # noqa: S603 - explicit argv, no shell
                full,
                input=input_bytes,
                capture_output=True,
                timeout=limit,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ContainerError(
                f"docker exec in {name} timed out after {limit}s"
            ) from exc
        except OSError as exc:
            raise ContainerError(f"cannot run docker: {exc}") from exc
        return ExecResult(
            exit_code=completed.returncode,
            stdout=(completed.stdout or b"").decode("utf-8", "replace"),
            stderr=(completed.stderr or b"").decode("utf-8", "replace"),
        )

    def exec_stream(self, name: str, command: list[str]) -> ExecStream:
        """Open a bidirectional byte stream to a command in the container."""

        info = self._require_managed_container(name)
        if not info.running:
            raise ContainerError(f"container is not running: {name}")
        if not command:
            raise ContainerError("exec command must not be empty")
        full = [*self.base_args, "exec", "--interactive", name, *command]
        if self.on_command is not None:
            self.on_command(redact_args(full))
        stream = self.runner.stream(full)
        return ExecStream(stdin=stream.stdin, stdout=stream.stdout, close=stream.close)

    # ----------------------------------------------------------------- images
    def image_exists(self, ref: str) -> bool:
        return self._run(["image", "inspect", ref]).ok

    def image_inspect(self, ref: str) -> ImageInfo:
        result = self._run(["image", "inspect", ref])
        if not result.ok:
            raise RuntimeFailure(f"image not found: {ref}")
        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeFailure(f"cannot parse image inspect output for {ref}") from exc
        if isinstance(raw, list):
            if not raw:
                raise RuntimeFailure(f"image inspect returned no data for {ref}")
            raw = raw[0]
        if not isinstance(raw, dict):
            raise RuntimeFailure(f"unexpected image inspect output for {ref}")
        config_raw = raw.get("Config")
        config: dict[str, Any] = config_raw if isinstance(config_raw, dict) else {}
        return ImageInfo(
            id=str(raw.get("Id", "")),
            tags=[str(tag) for tag in raw.get("RepoTags", []) or []],
            created=str(raw.get("Created", "")),
            labels=parse_labels(config.get("Labels")),
        )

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
        args = [
            "build",
            "--file",
            dockerfile,
            "--tag",
            tag,
            "--progress",
            "plain",
            "--pull=false",
        ]
        if platform:
            args.extend(["--platform", platform])
        if no_cache:
            args.append("--no-cache")
        for key, value in sorted((labels or {}).items()):
            args.extend(["--label", f"{key}={value}"])
        for key, value in sorted((build_args or {}).items()):
            args.extend(["--build-arg", f"{key}={value}"])
        args.append(context)
        result = self._run(args, timeout=timeout or max(self.settings.timeout_seconds, 3600))
        if not result.ok:
            detail = (result.stderr or result.stdout).strip()
            raise RuntimeFailure(
                f"image build failed for {tag} (exit {result.returncode}): "
                f"{redact_text(detail[-4000:])}"
            )
        return result.stdout + result.stderr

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
        if not command:
            raise ContainerError("ephemeral command must not be empty")
        if network != "none" and not _NETWORK_RE.fullmatch(network):
            raise ContainerError(f"invalid ephemeral network: {network!r}")
        user_match = re.fullmatch(r"(\d+):(\d+)", user)
        if user_match is None or int(user_match.group(1)) == 0:
            raise ContainerError(
                "ephemeral containers must run as a numeric non-root uid:gid"
            )
        args = [
            "run",
            "--rm",
            "--network",
            network,
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            user,
            "--workdir",
            "/tmp",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=256m",
            "--pids-limit",
            "128",
            "--memory",
            "512m",
            "--cpus",
            "1",
            "--log-driver",
            "none",
            "--env",
            "HOME=/tmp",
            "--env",
            "TMPDIR=/tmp",
        ]
        for key, value in sorted((env or {}).items()):
            args.extend(["--env", f"{key}={value}"])
        if entrypoint:
            args.extend(["--entrypoint", entrypoint])
        args.append(image)
        args.extend(command)
        result = self._run(args, timeout=timeout)
        return ExecResult(
            exit_code=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )
