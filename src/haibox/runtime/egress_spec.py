"""The scope-enforcing egress proxy specification.

The proxy is a separate container, not a process inside the runner.  That is
the whole point of ADR-0012: a runner on an ``--internal`` network has no
default route, so the only way a scoped runner can reach an authorised
external target is through something that *does* have a route — and that
something must be a container whose egress decisions HAIBOX controls.

The shape is therefore:

* the proxy container sits on the engagement network (the same internal
  segment the runner is on), so the runner can address it;
* the proxy container also sits on an egress segment, a plain bridge with a
  default route, so it — and only it — can leave the host;
* the runner never joins the egress segment and keeps no route, so a runner
  that ignores ``HTTP_PROXY`` gets no egress at all;
* the proxy reads the same scope file the runner sees and applies the same
  matcher, so the scope means the same thing on both sides.

The proxy is not privileged: no capabilities, no devices, no published
ports, no host directory except the read-only scope file and the read-only
copy of the platform package it runs from.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from haibox.errors import ValidationError
from haibox.paths import validate_engagement_id

if TYPE_CHECKING:  # pragma: no cover - typing only
    from haibox.models import Engagement
    from haibox.paths import Paths

#: The proxy runs from the smallest catalog image: it only needs Python and
#: the standard library.  Keeping it off the tool images means the proxy
#: shares no tooling with a runner.
EGRESS_PROXY_IMAGE = "haibox/core:0.1.0"

#: Where the platform package is mounted inside the proxy container.
PACKAGE_MOUNT = "/opt/haibox"

_NAME_RE = re.compile(r"^haibox-[a-z0-9][a-z0-9-]{0,61}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:+-]*$")
_MEMORY_RE = re.compile(r"^[1-9][0-9]*[bkmg]?$", re.IGNORECASE)


@dataclass(frozen=True)
class EgressProxySpec:
    """One egress proxy container."""

    engagement_id: str
    network: str
    egress_network: str
    scope_file: Path
    package_root: Path
    uid: int
    gid: int
    image: str = EGRESS_PROXY_IMAGE
    port: int = 3129
    cpus: float = 0.5
    memory: str = "256m"
    pids_limit: int = 64

    def __post_init__(self) -> None:
        try:
            validate_engagement_id(self.engagement_id)
        except Exception as exc:
            raise ValidationError(f"invalid engagement id: {self.engagement_id!r}") from exc
        if not _NAME_RE.fullmatch(self.name):
            raise ValidationError(f"invalid proxy container name: {self.name!r}")
        if not _NAME_RE.fullmatch(self.network):
            raise ValidationError(f"invalid engagement network name: {self.network!r}")
        if not _NAME_RE.fullmatch(self.egress_network):
            raise ValidationError(f"invalid egress network name: {self.egress_network!r}")
        if self.network == self.egress_network:
            raise ValidationError("the egress segment must be a separate network")
        if not _IMAGE_RE.fullmatch(self.image) or self.image.startswith("-"):
            raise ValidationError(f"invalid image reference: {self.image!r}")
        if self.uid <= 0 or self.gid <= 0:
            raise ValidationError("the proxy must run as a non-root UID and GID")
        if not 1024 <= self.port <= 65535:
            raise ValidationError("the proxy port must be between 1024 and 65535")
        if not 0 < self.cpus <= 8:
            raise ValidationError("the proxy cpus must be between 0 and 8")
        if not _MEMORY_RE.fullmatch(self.memory):
            raise ValidationError("the proxy memory must look like '256m'")
        if not 16 <= self.pids_limit <= 512:
            raise ValidationError("the proxy pids_limit must be between 16 and 512")
        for label, path in (("scope", self.scope_file), ("package", self.package_root)):
            if not path.is_absolute():
                raise ValidationError(f"the {label} path must be absolute")
            if "," in str(path):
                raise ValidationError(
                    f"the {label} path must not contain a comma (Docker --mount syntax)"
                )
            if path.is_symlink():
                raise ValidationError(f"the {label} path must not be a symbolic link")
        if not self.scope_file.is_file():
            raise ValidationError(f"scope file does not exist: {self.scope_file}")
        if not self.package_root.is_dir():
            raise ValidationError(f"package directory does not exist: {self.package_root}")

    @classmethod
    def from_engagement(cls, engagement: Engagement, paths: Paths) -> EgressProxySpec:
        """Build the proxy specification for an engagement.

        The platform package is mounted read-only into the proxy container:
        the proxy enforces the scope with the very same matcher the CLI
        uses, and the container runs the smallest catalog image, which has
        Python but not the platform's dependencies.
        """

        import haibox  # local import: the package directory is what we mount

        runtime = engagement.runtime
        engagement_id = engagement.id
        network = runtime.network_name
        if network == "none":
            raise ValidationError("the egress proxy needs a network")
        scope_file = paths.scope_file(engagement_id)
        package_root = Path(haibox.__file__).resolve().parent
        return cls(
            engagement_id=engagement_id,
            network=network,
            egress_network=f"{network}-egress",
            scope_file=scope_file,
            package_root=package_root,
            uid=runtime.uid,
            gid=runtime.gid,
            port=runtime.egress_port,
        )

    @property
    def name(self) -> str:
        return f"haibox-egress-{self.engagement_id}"

    @property
    def hostname(self) -> str:
        return f"egress-{self.engagement_id}"

    @property
    def url(self) -> str:
        """The proxy address the runner is told to use."""

        return f"http://{self.name}:{self.port}"

    def to_create_args(self) -> list[str]:
        """Return the ``docker create`` arguments for the proxy."""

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
            PACKAGE_MOUNT,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=16m",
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
            "--label",
            "haibox.managed=true",
            "--label",
            "haibox.kind=egress-proxy",
            "--label",
            f"haibox.engagement={self.engagement_id}",
            "--label",
            f"haibox.image={self.image}",
            "--label",
            "haibox.created-by=haibox-platform",
            "--env",
            "HAIBOX_EGRESS_SCOPE=/etc/haibox/scope.json",
            "--env",
            f"HAIBOX_EGRESS_PORT={self.port}",
            "--env",
            f"PYTHONPATH={PACKAGE_MOUNT}",
            "--mount",
            f"type=bind,source={self.scope_file},target=/etc/haibox/scope.json,readonly",
            "--mount",
            f"type=bind,source={self.package_root},target={PACKAGE_MOUNT}/haibox,readonly",
            "--entrypoint",
            "python3",
            self.image,
            "-m",
            "haibox.egress_main",
        ]
        return args

    def describe(self) -> dict[str, object]:
        return {
            "name": self.name,
            "image": self.image,
            "network": self.network,
            "egress_network": self.egress_network,
            "port": self.port,
            "uid": self.uid,
            "gid": self.gid,
            "scope_file": str(self.scope_file),
            "read_only": True,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "published_ports": [],
        }


__all__ = ["EGRESS_PROXY_IMAGE", "EgressProxySpec"]
