"""Validated data models shared by the CLI and the services."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_CONTAINER_NAME_RE = re.compile(r"^haibox-[a-z0-9][a-z0-9-]{0,61}$")
_NETWORK_NAME_RE = re.compile(r"^(haibox-[a-z0-9][a-z0-9-]{0,61}|none)$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MEMORY_RE = re.compile(r"^[1-9][0-9]*[bkmg]?$", re.IGNORECASE)
_HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DURATION_RE = re.compile(r"^[1-9][0-9]*[smh]$")

# Capabilities that a profile may request. Everything else is refused even if
# a future profile or user configuration asks for it.
ALLOWED_CAPABILITIES = frozenset({"NET_RAW", "NET_BIND_SERVICE"})

# Environment variables that must never be injected into an engagement
# container. They either change Docker client behaviour or preload host code.
FORBIDDEN_ENV_KEYS = frozenset(
    {
        "DOCKER_HOST",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "DOCKER_CONFIG",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    }
)


def _current_uid() -> int:
    return os.getuid() if hasattr(os, "getuid") else 1000


def _current_gid() -> int:
    return os.getgid() if hasattr(os, "getgid") else 1000


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class ActionClass(StrEnum):
    """Declared blast radius of one command (ADR-0013).

    The manual lane may run any class after an explicit confirmation; the
    future AI broker may only run up to a configured ceiling and never
    ``exploit`` without human approval.  The class is recorded in the command
    log, so the claim is auditable rather than aspirational.
    """

    read_only = "read_only"
    enumerate = "enumerate"
    vulnerability_check = "vulnerability_check"
    exploit = "exploit"


#: The blast radius order, least to most destructive (ADR-0013).  Declared
#: once so the manual lane, the broker ceiling, and any later consumer agree
#: on one order instead of re-deriving it from the enum's members.
ACTION_CLASS_ORDER: tuple[ActionClass, ...] = (
    ActionClass.read_only,
    ActionClass.enumerate,
    ActionClass.vulnerability_check,
    ActionClass.exploit,
)


def action_class_rank(action_class: ActionClass) -> int:
    """Return the destructive-effect rank of an action class (0 is least)."""

    return ACTION_CLASS_ORDER.index(action_class)


def action_class_at_most(action_class: ActionClass, ceiling: ActionClass) -> bool:
    """True when ``action_class`` is no more destructive than ``ceiling``."""

    return action_class_rank(action_class) <= action_class_rank(ceiling)


class Scope(StrictModel):
    """Authorized targets for one engagement.

    Entries are hostnames, URLs, IP addresses, or CIDRs. Exclusions always win.
    An empty ``allowed`` list denies everything.

    The lifecycle fields turn the scope into evidence rather than a mutable
    note: they record who authorised it, under which reference, for which time
    window, and (through ``compute_scope_hash`` in :mod:`haibox.scope`) which
    exact content was authorised.  The hash itself is recorded in the audit
    chain, never here: a self-hash proves nothing against a tampered file.
    """

    allowed: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    notes: str = ""
    engagement_id: str = ""
    authorized_by: str = ""
    authorization_ref: str = ""
    not_before: datetime | None = None
    expires: datetime | None = None
    created_at: datetime | None = None

    @field_validator("allowed", "excluded")
    @classmethod
    def _clean_entries(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            value = value.strip()
            if not value:
                raise ValueError("scope entries must not be empty")
            cleaned.append(value)
        return cleaned

    @field_validator("allowed_ports")
    @classmethod
    def _valid_ports(cls, values: list[int]) -> list[int]:
        for value in values:
            if not 1 <= value <= 65535:
                raise ValueError(f"invalid port: {value}")
        return sorted(set(values))

    @field_validator("engagement_id")
    @classmethod
    def _optional_engagement_id(cls, value: str) -> str:
        value = value.strip()
        if value and not _ID_RE.fullmatch(value):
            raise ValueError("invalid engagement id in scope")
        return value

    @field_validator("authorized_by", "authorization_ref")
    @classmethod
    def _clean_authority(cls, value: str) -> str:
        value = value.strip()
        if "\n" in value or "\r" in value:
            raise ValueError("authorisation fields must be a single line")
        if len(value) > 200:
            raise ValueError("authorisation fields must be at most 200 characters")
        return value

    @field_validator("not_before", "expires", "created_at")
    @classmethod
    def _aware_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _window_order(self) -> Scope:
        if self.not_before and self.expires and self.not_before >= self.expires:
            raise ValueError("scope not_before must be earlier than expires")
        return self


class ResourceLimits(StrictModel):
    cpus: float = 2.0
    memory: str = "4g"
    pids_limit: int = 512
    workspace_quota: str = ""

    @field_validator("cpus")
    @classmethod
    def _valid_cpus(cls, value: float) -> float:
        if not 0 < value <= 64:
            raise ValueError("cpus must be between 0 and 64")
        return value

    @field_validator("memory")
    @classmethod
    def _valid_memory(cls, value: str) -> str:
        value = value.strip().lower()
        if not _MEMORY_RE.fullmatch(value):
            raise ValueError("memory must look like '512m' or '4g'")
        return value

    @field_validator("pids_limit")
    @classmethod
    def _valid_pids(cls, value: int) -> int:
        if not 16 <= value <= 4096:
            raise ValueError("pids_limit must be between 16 and 4096")
        return value

    @field_validator("workspace_quota")
    @classmethod
    def _valid_workspace_quota(cls, value: str) -> str:
        value = value.strip().lower()
        if value and not re.fullmatch(r"[1-9][0-9]*[bkmg]?", value):
            raise ValueError("workspace_quota must look like '512m', '2g', or '1073741824'")
        return value


def _valid_duration(value: str) -> str:
    value = value.strip().lower()
    if not _DURATION_RE.fullmatch(value):
        raise ValueError("durations must look like '30s', '5m', or '1h'")
    return value


class Healthcheck(StrictModel):
    """In-container health probe.

    Docker runs the command inside the runner as the runner user with
    ``/bin/sh -c``.  It adds no host access, so the deny-by-default container
    shape is unchanged; the probe only reports state to Docker.
    """

    command: str
    interval: str = "30s"
    timeout: str = "5s"
    retries: int = 3
    start_period: str = "5s"

    @field_validator("command")
    @classmethod
    def _valid_command(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("healthcheck command must not be empty")
        if "\n" in value or "\r" in value:
            raise ValueError("healthcheck command must be a single line")
        if len(value) > 512:
            raise ValueError("healthcheck command is longer than 512 characters")
        return value

    @field_validator("interval", "timeout", "start_period")
    @classmethod
    def _valid_intervals(cls, value: str) -> str:
        return _valid_duration(value)

    @field_validator("retries")
    @classmethod
    def _valid_retries(cls, value: int) -> int:
        if not 1 <= value <= 10:
            raise ValueError("healthcheck retries must be between 1 and 10")
        return value


class RuntimeSettings(StrictModel):
    """Security-relevant container shape frozen at engagement creation.

    A later profile edit must not silently widen an existing engagement, so
    capabilities and environment are copied into the engagement metadata.
    """

    container_name: str
    network_name: str
    cpus: float
    memory: str
    pids_limit: int
    uid: int
    gid: int
    network_mode: Literal["isolated", "none", "scoped"] = "isolated"
    capabilities: list[str] = Field(default_factory=list)
    environment: dict[str, str] = Field(default_factory=dict)
    healthcheck: Healthcheck | None = None
    workspace_quota: str = ""
    egress_proxy: bool = False
    egress_port: int = 3129

    @field_validator("egress_port")
    @classmethod
    def _valid_egress_port(cls, value: int) -> int:
        if not 1024 <= value <= 65535:
            raise ValueError("egress_port must be between 1024 and 65535")
        return value

    @field_validator("workspace_quota")
    @classmethod
    def _valid_workspace_quota(cls, value: str) -> str:
        value = value.strip().lower()
        if value and not re.fullmatch(r"[1-9][0-9]*[bkmg]?", value):
            raise ValueError("workspace_quota must look like '512m', '2g', or '1073741824'")
        return value

    @field_validator("container_name")
    @classmethod
    def _valid_container_name(cls, value: str) -> str:
        if not _CONTAINER_NAME_RE.fullmatch(value):
            raise ValueError("container_name must match haibox-<id>")
        return value

    @field_validator("network_name")
    @classmethod
    def _valid_network_name(cls, value: str) -> str:
        if not _NETWORK_NAME_RE.fullmatch(value):
            raise ValueError("network_name must be a haibox-<id> network or 'none'")
        return value

    @field_validator("uid", "gid")
    @classmethod
    def _non_root(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("engagement containers must run as a non-root UID/GID")
        return value

    @field_validator("capabilities")
    @classmethod
    def _allowed_capabilities(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - ALLOWED_CAPABILITIES)
        if unknown:
            raise ValueError(f"capabilities not allowed: {', '.join(unknown)}")
        return sorted(set(values))

    @field_validator("environment")
    @classmethod
    def _safe_environment(cls, values: dict[str, str]) -> dict[str, str]:
        for key in values:
            if not _ENV_KEY_RE.fullmatch(key):
                raise ValueError(f"invalid environment variable name: {key!r}")
            if key in FORBIDDEN_ENV_KEYS:
                raise ValueError(f"environment variable is not allowed: {key}")
        return values

    @model_validator(mode="after")
    def _network_consistency(self) -> RuntimeSettings:
        if self.network_mode == "none" and self.network_name != "none":
            raise ValueError("network_mode 'none' requires network_name 'none'")
        if self.network_mode in ("isolated", "scoped") and self.network_name == "none":
            raise ValueError(f"network_mode '{self.network_mode}' requires a haibox network")
        if self.egress_proxy and self.network_mode != "scoped":
            raise ValueError(
                "the egress proxy needs the 'scoped' network mode: the isolated "
                "profile has no route to authorise and 'none' has no network"
            )
        return self


class Engagement(StrictModel):
    api_version: Literal["haibox/v1"] = "haibox/v1"
    kind: Literal["Engagement"] = "Engagement"
    id: str
    name: str
    created_at: datetime
    updated_at: datetime
    owner: str
    profile: str
    image: str
    scope: Scope
    runtime: RuntimeSettings
    # Hash of the scope snapshot and of the resolved profile, both frozen at
    # creation.  They detect a silently edited snapshot; the authoritative
    # copy of the scope hash lives in the hash-chained audit log.
    scope_hash: str = ""
    profile_hash: str = ""
    vpn_provider: str = "local"
    status: Literal["active", "archived"] = "active"
    notes: str = ""

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if not _ID_RE.fullmatch(value):
            raise ValueError(
                "engagement id must be 1-40 lowercase letters, digits, or hyphens, "
                "and must start with a letter or digit"
            )
        return value

    @field_validator("name")
    @classmethod
    def _non_empty_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("engagement name must not be empty")
        return value

    @field_validator("profile")
    @classmethod
    def _valid_profile_name(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid profile name")
        return value

    @field_validator("image")
    @classmethod
    def _valid_image(cls, value: str) -> str:
        value = value.strip()
        if not value or value.startswith("-") or any(ch.isspace() for ch in value):
            raise ValueError("invalid image reference")
        return value

    @field_validator("vpn_provider")
    @classmethod
    def _valid_vpn_provider(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid VPN provider name")
        return value

    @field_validator("scope_hash", "profile_hash")
    @classmethod
    def _optional_hash(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("hashes must be 64 lowercase hex characters or empty")
        return value


class VpnProfile(StrictModel):
    """Host-only VPN profile metadata.

    The configuration file itself is stored next to this metadata under the
    HAIBOX data directory. It is never embedded in YAML and never mounted into
    an engagement runner.
    """

    api_version: Literal["haibox/v1"] = "haibox/v1"
    kind: Literal["VpnProfile"] = "VpnProfile"
    name: str
    type: Literal["wireguard", "openvpn"]
    description: str = ""
    config_file: str = "vpn.conf"
    # ``full`` requires the default route through the tunnel; ``split`` requires
    # the declared private routes through it and no default route off it. HTB
    # and THM are split-tunnel lab VPNs: they push lab routes, not a default
    # route, so a full-tunnel-only gate would refuse a healthy connection.
    mode: Literal["full", "split"] = "full"
    routes: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid VPN profile name")
        return value

    @field_validator("config_file")
    @classmethod
    def _fixed_config_file(cls, value: str) -> str:
        if value != "vpn.conf":
            raise ValueError("VPN config_file must be 'vpn.conf'")
        return value

    @field_validator("description")
    @classmethod
    def _clean_description(cls, value: str) -> str:
        return value.strip()

    @field_validator("routes")
    @classmethod
    def _valid_routes(cls, values: list[str]) -> list[str]:
        normalised: list[str] = []
        seen: set[str] = set()
        for value in values:
            raw = value.strip()
            try:
                network = ipaddress.ip_network(raw, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid VPN route CIDR: {value!r}") from exc
            if not network.is_private:
                raise ValueError(f"VPN route must be a private CIDR: {value!r}")
            text = str(network)
            if text not in seen:
                seen.add(text)
                normalised.append(text)
        return normalised

    @model_validator(mode="after")
    def _split_requires_routes(self) -> VpnProfile:
        if self.mode == "split" and not self.routes:
            raise ValueError("a split-tunnel VPN profile requires at least one --route")
        return self


class Profile(StrictModel):
    api_version: Literal["haibox/v1"] = "haibox/v1"
    name: str
    description: str = ""
    image: str
    status: Literal["active", "experimental", "planned"] = "active"
    network: Literal["isolated", "none", "scoped"] = "isolated"
    gateway_required: bool = False
    resources: ResourceLimits = Field(default_factory=ResourceLimits)
    capabilities: list[str] = Field(default_factory=list)
    environment: dict[str, str] = Field(default_factory=dict)
    tools: list[str] = Field(default_factory=list)
    healthcheck: Healthcheck | None = None

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid profile name")
        return value

    @field_validator("image")
    @classmethod
    def _valid_image(cls, value: str) -> str:
        value = value.strip()
        if not value or value.startswith("-") or any(ch.isspace() for ch in value):
            raise ValueError("invalid image reference")
        return value

    @field_validator("capabilities")
    @classmethod
    def _allowed_capabilities(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - ALLOWED_CAPABILITIES)
        if unknown:
            raise ValueError(f"capabilities not allowed: {', '.join(unknown)}")
        return sorted(set(values))

    @field_validator("environment")
    @classmethod
    def _safe_environment(cls, values: dict[str, str]) -> dict[str, str]:
        for key in values:
            if not _ENV_KEY_RE.fullmatch(key):
                raise ValueError(f"invalid environment variable name: {key!r}")
            if key in FORBIDDEN_ENV_KEYS:
                raise ValueError(f"environment variable is not allowed: {key}")
        return values


class CustomTool(StrictModel):
    """A host-provided tool exposed read-only inside engagement runners.

    ``profiles`` scopes a tool to specific engagement profiles. An empty list
    means the tool is global and is exposed to every profile, which keeps
    existing manifests working. A non-empty list exposes it only to the named
    profiles, so a ``web-security`` tool is not mounted into a ``core`` or
    ``osint`` runner.
    """

    name: str
    file: str
    description: str = ""
    sha256: str
    profiles: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid custom tool name")
        return value

    @field_validator("profiles")
    @classmethod
    def _valid_profiles(cls, values: list[str]) -> list[str]:
        cleaned = sorted({value.strip() for value in values})
        for value in cleaned:
            if not _NAME_RE.fullmatch(value):
                raise ValueError(f"invalid profile name for custom tool: {value!r}")
        return cleaned

    @field_validator("file")
    @classmethod
    def _valid_file(cls, value: str) -> str:
        if value.startswith("/") or ".." in Path(value).parts:
            raise ValueError("custom tool file must stay inside bin/")
        parts = value.split("/")
        if len(parts) != 2 or parts[0] != "bin":
            raise ValueError("custom tool file must be 'bin/<name>'")
        if not _NAME_RE.fullmatch(parts[1]):
            raise ValueError("invalid custom tool file name")
        return value

    @field_validator("sha256")
    @classmethod
    def _valid_sha256(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("custom tool sha256 must be lowercase hex")
        return value

    @model_validator(mode="after")
    def _file_matches_name(self) -> CustomTool:
        if self.file != f"bin/{self.name}":
            raise ValueError("custom tool file must be bin/<tool name>")
        return self


class CustomToolsManifest(StrictModel):
    api_version: Literal["haibox/v1"] = "haibox/v1"
    kind: Literal["CustomTools"] = "CustomTools"
    tools: list[CustomTool] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_names(self) -> CustomToolsManifest:
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("custom tool names must be unique")
        return self


class ImageTool(StrictModel):
    name: str
    version: str
    verify: str
    # Most ``verify`` commands are liveness probes (``command -v``, ``test -x``)
    # and cannot print a version, so the version assertion is opt-in per tool
    # and must be enabled only after a real ``image verify`` run showed the pin
    # in the output.
    verify_version: bool = False
    source: str = ""
    checksum: str = ""
    licence: str = ""
    install_path: str = ""

    @field_validator("source", "checksum", "licence", "install_path")
    @classmethod
    def _metadata_line(cls, value: str) -> str:
        if value.splitlines() not in ([], [value]) or "\x00" in value:
            raise ValueError("image tool metadata must be single-line")
        if len(value) > 1024 or value.lstrip().startswith("-"):
            raise ValueError("invalid image tool metadata")
        return value

    @field_validator("checksum")
    @classmethod
    def _valid_checksum(cls, value: str) -> str:
        if value and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("image tool checksum must be a lowercase SHA-256 hex digest")
        return value

    @field_validator("name", "version", "verify")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("image tool fields must not be empty")
        return value


class ImageManifest(StrictModel):
    api_version: Literal["haibox/v1"] = "haibox/v1"
    name: str
    version: str
    status: Literal["active", "experimental", "planned"] = "active"
    description: str = ""
    base: str
    dockerfile: str = "Dockerfile"
    context: str = "."
    platforms: list[str] = Field(default_factory=lambda: ["linux/amd64"])
    depends_on: list[str] = Field(default_factory=list)
    tools: list[ImageTool] = Field(default_factory=list)
    build_args: dict[str, str] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid image name")
        return value

    @field_validator("version")
    @classmethod
    def _valid_version(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ch.isspace() for ch in value):
            raise ValueError("invalid image version")
        return value

    @field_validator("base")
    @classmethod
    def _valid_base(cls, value: str) -> str:
        value = value.strip()
        if not value or value.startswith("-") or any(ch.isspace() for ch in value):
            raise ValueError("invalid base image reference")
        return value

    @field_validator("dockerfile", "context")
    @classmethod
    def _relative_path(cls, value: str) -> str:
        value = value.strip()
        if not value or value.startswith("/"):
            raise ValueError("image paths must be relative")
        if ".." in Path(value).parts:
            raise ValueError("image paths must not escape the image directory")
        return value

    @field_validator("depends_on")
    @classmethod
    def _valid_dependencies(cls, values: list[str]) -> list[str]:
        for value in values:
            if not _NAME_RE.fullmatch(value):
                raise ValueError(f"invalid image dependency name: {value!r}")
        if len(values) != len(set(values)):
            raise ValueError("image dependencies must be unique")
        return values

    @field_validator("build_args")
    @classmethod
    def _safe_build_args(cls, values: dict[str, str]) -> dict[str, str]:
        for key, value in values.items():
            if not _ENV_KEY_RE.fullmatch(key):
                raise ValueError(f"invalid build argument name: {key!r}")
            if "\n" in value or "\r" in value:
                raise ValueError("build argument values must be single-line")
        return values

    @model_validator(mode="after")
    def _unique_tools(self) -> ImageManifest:
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("image tool names must be unique")
        if self.name in self.depends_on:
            raise ValueError("an image must not depend on itself")
        return self

    @property
    def image_ref(self) -> str:
        return f"haibox/{self.name}:{self.version}"


class DockerSettings(StrictModel):
    context: str | None = "haibox"
    host: str | None = None
    require_dedicated_context: bool = True
    timeout_seconds: int = 120

    @field_validator("timeout_seconds")
    @classmethod
    def _valid_timeout(cls, value: int) -> int:
        if not 5 <= value <= 3600:
            raise ValueError("timeout_seconds must be between 5 and 3600")
        return value

    @field_validator("host")
    @classmethod
    def _valid_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or value.startswith("-") or any(ch.isspace() for ch in value):
            raise ValueError("invalid Docker host")
        return value

    @model_validator(mode="after")
    def _endpoint(self) -> DockerSettings:
        if self.context and self.host:
            raise ValueError("set only one of docker.context or docker.host")
        if (
            self.require_dedicated_context
            and not self.host
            and (not self.context or self.context == "default")
        ):
            raise ValueError(
                "docker.context must name a dedicated context (not 'default'), "
                "or set docker.host"
            )
        return self


class DefaultSettings(StrictModel):
    profile: str = "web-security"
    cpus: float = 2.0
    memory: str = "4g"
    pids_limit: int = 512
    uid: int = Field(default_factory=_current_uid)
    gid: int = Field(default_factory=_current_gid)

    @field_validator("profile")
    @classmethod
    def _valid_profile(cls, value: str) -> str:
        if not _NAME_RE.fullmatch(value):
            raise ValueError("invalid default profile name")
        return value


class AuditSettings(StrictModel):
    enabled: bool = True
    hash_chain: bool = True


class VaultSettings(StrictModel):
    """The `haibox-vault` identity that owns secrets and audit state.

    HAIBOX does not manage host accounts, so the identity is a numeric
    owner (uid/gid) that the operator provisions once.  A uid of 0 means the
    vault is not configured: the operator account keeps ownership and the
    status command reports the vault as unprovisioned.
    """

    uid: int = 0
    gid: int = 0
    name: str = "haibox-vault"
    path: str = ""

    @field_validator("uid")
    @classmethod
    def _valid_uid(cls, value: int) -> int:
        if value != 0 and not 1 <= value <= 0xFFFFFFFE:
            raise ValueError("vault uid must be 0 (unconfigured) or a real user id")
        return value

    @field_validator("gid")
    @classmethod
    def _valid_gid(cls, value: int) -> int:
        if value != 0 and not 1 <= value <= 0xFFFFFFFE:
            raise ValueError("vault gid must be 0 (unconfigured) or a real group id")
        return value

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value):
            raise ValueError("invalid vault identity name")
        return value


class SinkSettings(StrictModel):
    """Off-VM append-only sink for audit and evidence copies.

    The sink is a directory on another host or another volume (a network
    share, a removable disk, a second machine).  Audit entries are appended
    to it and evidence artifacts are copied into it; nothing in the sink is
    ever rewritten or removed.
    """

    path: str = ""
    enabled: bool = False

    @field_validator("path")
    @classmethod
    def _valid_path(cls, value: str) -> str:
        value = value.strip()
        if value and not value.startswith("/"):
            raise ValueError("sink path must be an absolute path")
        return value


NetworkProfile = Literal["isolated", "scoped"]
NetworkMode = Literal["isolated", "none", "scoped"]


class NetworkSettings(StrictModel):
    """Engagement network profile.

    ``isolated`` creates an internal bridge with Docker's ``isolated`` gateway
    mode, so the host has no address on the engagement bridge. The legacy
    ``internal`` profile was removed because it left the host gateway, and
    therefore Fedora host SSH, reachable from runners.
    """

    profile: NetworkProfile = "isolated"


class HAIBOXConfig(StrictModel):
    api_version: Literal["haibox/v1"] = "haibox/v1"
    docker: DockerSettings = Field(default_factory=DockerSettings)
    network: NetworkSettings = Field(default_factory=NetworkSettings)
    defaults: DefaultSettings = Field(default_factory=DefaultSettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    vault: VaultSettings = Field(default_factory=VaultSettings)
    sink: SinkSettings = Field(default_factory=SinkSettings)
