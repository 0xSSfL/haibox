"""The deny-by-default container specification.

There is deliberately no pass-through of arbitrary Docker flags.  Every option
that reaches the daemon is constructed here and covered by validation.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from haibox.errors import ValidationError
from haibox.models import (
    ALLOWED_CAPABILITIES,
    FORBIDDEN_ENV_KEYS,
    Engagement,
    Healthcheck,
    NetworkMode,
)
from haibox.paths import Paths
from haibox.runtime.base import labels_for

_NAME_RE = re.compile(r"^haibox-[a-z0-9][a-z0-9-]{0,61}$")
_NETWORK_RE = re.compile(r"^(haibox-[a-z0-9][a-z0-9-]{0,61}|none)$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MEMORY_RE = re.compile(r"^[1-9][0-9]*[bkmg]?$", re.IGNORECASE)
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:+-]*$")

_QUOTA_MULTIPLIERS = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def quota_bytes(value: str) -> int:
    """Parse a Docker-style size (``512m``, ``2g``, ``1073741824``)."""

    text = value.strip().lower()
    if not text:
        raise ValidationError("quota must not be empty")
    unit = text[-1] if not text[-1].isdigit() else ""
    number = text[:-1] if unit else text
    try:
        amount = int(number)
    except ValueError as exc:
        raise ValidationError(f"invalid quota: {value!r}") from exc
    return amount * _QUOTA_MULTIPLIERS.get(unit, 1)


def workspace_usage(path: Path) -> int:
    """Bytes the workspace tree occupies on disk.

    The block count is used instead of the file size so that sparse files and
    hard links are counted the way the filesystem accounts for them.
    """

    total = 0
    for entry in path.rglob("*"):
        try:
            stat = entry.stat()
        except OSError:
            continue
        if not entry.is_symlink():
            total += stat.st_blocks * 512
    return total


@dataclass(frozen=True)
class ContainerSpec:
    image: str
    name: str
    network: str
    workspace: Path
    scope_file: Path
    uid: int
    gid: int
    cpus: float
    memory: str
    pids_limit: int
    capabilities: list[str] = field(default_factory=list)
    environment: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    network_profile: NetworkMode = "isolated"
    healthcheck: Healthcheck | None = None
    workspace_quota: str = ""
    hostname: str = ""
    sleep_command: tuple[str, ...] = ("/bin/sh", "-c", "exec sleep infinity")
    custom_tools: Path | None = None

    def __post_init__(self) -> None:
        if not _IMAGE_RE.fullmatch(self.image) or self.image.startswith("-"):
            raise ValidationError(f"invalid image reference: {self.image!r}")
        if not _NAME_RE.fullmatch(self.name):
            raise ValidationError(f"invalid container name: {self.name!r}")
        if not _NETWORK_RE.fullmatch(self.network):
            raise ValidationError(f"invalid network name: {self.network!r}")
        if self.uid <= 0 or self.gid <= 0:
            raise ValidationError("container UID and GID must be non-root")
        if not 0 < self.cpus <= 64:
            raise ValidationError("cpus must be between 0 and 64")
        if not _MEMORY_RE.fullmatch(self.memory):
            raise ValidationError("memory must look like '512m' or '4g'")
        if not 16 <= self.pids_limit <= 4096:
            raise ValidationError("pids_limit must be between 16 and 4096")
        if self.network_profile not in ("isolated", "none", "scoped"):
            raise ValidationError(f"invalid network profile: {self.network_profile!r}")
        unknown = sorted(set(self.capabilities) - ALLOWED_CAPABILITIES)
        if unknown:
            raise ValidationError(f"capabilities not allowed: {', '.join(unknown)}")
        for key in self.environment:
            if not _ENV_KEY_RE.fullmatch(key):
                raise ValidationError(f"invalid environment variable name: {key!r}")
            if key in FORBIDDEN_ENV_KEYS:
                raise ValidationError(f"environment variable is not allowed: {key}")
        if self.healthcheck is not None:
            if not self.healthcheck.command.strip():
                raise ValidationError("healthcheck command must not be empty")
            if self.healthcheck.command.startswith("-"):
                raise ValidationError("healthcheck command must not start with '-'")
        if self.workspace_quota:
            # The workspace is an independently bind-mounted host directory.
            # Docker's ``--storage-opt size=`` bounds the container's writable
            # layer, not a bind mount, so it would not enforce this limit — and
            # on a daemon without project-quota support it would make the
            # container impossible to create.  Until a real filesystem quota is
            # implemented, a requested workspace quota is refused instead of
            # silently downgraded to an advisory check.
            raise ValidationError(
                "a strict workspace quota is not enforced by this build: the workspace "
                "is a bind mount, so neither the Docker writable-layer quota nor a "
                "start-time size check bounds it during execution.  Remove "
                "--workspace-quota; strict enforcement is tracked as a release blocker "
                "in docs/roadmap.md"
            )
        if self.labels.get("haibox.managed") != "true":
            raise ValidationError("container must carry the haibox.managed=true label")
        if not self.workspace.is_absolute() or not self.scope_file.is_absolute():
            raise ValidationError("workspace and scope paths must be absolute")
        for label, path in (("workspace", self.workspace), ("scope", self.scope_file)):
            if "," in str(path):
                raise ValidationError(
                    f"{label} path must not contain a comma (Docker --mount syntax)"
                )
            if path.is_symlink():
                raise ValidationError(f"{label} path must not be a symbolic link")
        if self.custom_tools is not None:
            custom = self.custom_tools
            if not custom.is_absolute():
                raise ValidationError("custom tools path must be absolute")
            if "," in str(custom):
                raise ValidationError("custom tools path must not contain a comma")
            if custom.is_symlink():
                raise ValidationError("custom tools path must not be a symbolic link")
            if not custom.is_dir():
                raise ValidationError(f"custom tools path does not exist: {custom}")
        if not self.workspace.is_dir():
            raise ValidationError(f"workspace does not exist: {self.workspace}")
        if not self.scope_file.is_file():
            raise ValidationError(f"scope file does not exist: {self.scope_file}")
        hostname = self.hostname or self.name
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", hostname):
            raise ValidationError(f"invalid hostname: {hostname!r}")
        object.__setattr__(self, "hostname", hostname)
        object.__setattr__(self, "capabilities", sorted(set(self.capabilities)))

    @classmethod
    def from_engagement(cls, engagement: Engagement, paths: Paths) -> ContainerSpec:
        runtime = engagement.runtime
        network = "none" if runtime.network_mode == "none" else runtime.network_name
        environment = dict(runtime.environment)
        from haibox.custom_tools import (
            CUSTOM_TOOLS_BIN_CONTAINER_PATH,
            CUSTOM_TOOLS_CONTAINER_PATH,
            DEFAULT_RUNNER_PATH,
            materialize_profile_tools,
        )

        # Only the tools this profile may see are rendered into the mount, so a
        # tool scoped to another profile is absent rather than merely hidden.
        custom_tools = materialize_profile_tools(paths, engagement.profile)
        if custom_tools is not None:
            path_value = environment.get("PATH") or DEFAULT_RUNNER_PATH
            environment["PATH"] = f"{CUSTOM_TOOLS_BIN_CONTAINER_PATH}:{path_value}"
            environment["HAIBOX_CUSTOM_TOOLS"] = CUSTOM_TOOLS_CONTAINER_PATH
        return cls(
            image=engagement.image,
            name=runtime.container_name,
            network=network,
            workspace=paths.workspace_dir(engagement.id),
            scope_file=paths.scope_file(engagement.id),
            uid=runtime.uid,
            gid=runtime.gid,
            cpus=runtime.cpus,
            memory=runtime.memory,
            pids_limit=runtime.pids_limit,
            capabilities=list(runtime.capabilities),
            environment=environment,
            labels=labels_for(engagement.id, engagement.profile, engagement.image),
            network_profile=runtime.network_mode,
            healthcheck=runtime.healthcheck,
            workspace_quota=runtime.workspace_quota,
            custom_tools=custom_tools,
        )

    def to_create_args(self) -> list[str]:
        """Return ``docker create`` arguments, including the image and command."""

        args: list[str] = [
            "create",
            "--name",
            self.name,
            "--hostname",
            self.hostname,
            "--network",
            self.network,
            "--user",
            f"{self.uid}:{self.gid}",
            "--workdir",
            "/workspace",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=1g",
            "--tmpfs",
            "/run:rw,nosuid,nodev,noexec,size=64m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--init",
            "--ipc",
            "private",
            "--restart",
            "no",
            "--stop-timeout",
            "10",
            "--ulimit",
            "nofile=1024:4096",
            "--log-driver",
            "local",
            "--log-opt",
            "max-size=10m",
            "--log-opt",
            "max-file=3",
            "--cpus",
            f"{self.cpus:g}",
            "--memory",
            self.memory,
            "--pids-limit",
            str(self.pids_limit),
        ]
        for capability in self.capabilities:
            args.extend(["--cap-add", capability])
        if self.healthcheck is not None:
            # Docker runs this with /bin/sh -c inside the runner.  The value is
            # one argv element, so the host never shells out to build it.
            args.extend(
                [
                    "--health-cmd",
                    self.healthcheck.command,
                    "--health-interval",
                    self.healthcheck.interval,
                    "--health-timeout",
                    self.healthcheck.timeout,
                    "--health-retries",
                    str(self.healthcheck.retries),
                    "--health-start-period",
                    self.healthcheck.start_period,
                ]
            )
        for key in sorted(self.labels):
            args.extend(["--label", f"{key}={self.labels[key]}"])
        for key in sorted(self.environment):
            args.extend(["--env", f"{key}={self.environment[key]}"])
        args.extend(
            [
                "--mount",
                f"type=bind,source={self.workspace},target=/workspace",
                "--mount",
                f"type=bind,source={self.scope_file},"
                "target=/etc/haibox/scope.json,readonly",
            ]
        )
        if self.custom_tools is not None:
            args.extend(
                [
                    "--mount",
                    f"type=bind,source={self.custom_tools},"
                    "target=/opt/haibox/custom-tools,readonly",
                ]
            )
        args.extend(
            [
                "--entrypoint",
                self.sleep_command[0],
                self.image,
                *self.sleep_command[1:],
            ]
        )
        return args

    def describe(self) -> dict[str, object]:
        return {
            "image": self.image,
            "name": self.name,
            "network": self.network,
            "workspace": str(self.workspace),
            "scope_file": str(self.scope_file),
            "custom_tools": str(self.custom_tools) if self.custom_tools else None,
            "uid": self.uid,
            "gid": self.gid,
            "cpus": self.cpus,
            "memory": self.memory,
            "pids_limit": self.pids_limit,
            "capabilities": self.capabilities,
            "workspace_quota": self.workspace_quota,
            "environment_keys": sorted(self.environment),
            "labels": self.labels,
            "read_only": True,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
        }


def ensure_workspace_ownership(path: Path, uid: int, gid: int) -> None:
    """Best-effort check that a custom UID can write the workspace.

    We do not chown automatically: changing ownership of a host directory is a
    privileged operation and should be an explicit operator decision.
    """

    if not path.is_dir():
        raise ValidationError(f"workspace does not exist: {path}")
    candidates = [path]
    home = path / ".home"
    if home.is_dir():
        candidates.append(home)
    for candidate in candidates:
        stat = candidate.stat()
        if stat.st_uid != uid or stat.st_gid != gid:
            raise ValidationError(
                f"{candidate} is owned by {stat.st_uid}:{stat.st_gid}, "
                f"but the container runs as {uid}:{gid}; "
                "create the engagement with matching --uid/--gid or adjust ownership explicitly"
            )
        if not os.access(candidate, os.W_OK):
            raise ValidationError(f"workspace path is not writable: {candidate}")
