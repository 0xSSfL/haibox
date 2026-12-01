"""Deny-by-default container specification tests."""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path

import pytest
from pydantic import ValidationError as PydanticValidationError

from haibox.custom_tools import require_custom_tools
from haibox.engagement import EngagementManager
from haibox.errors import ConfigError, ValidationError
from haibox.models import Engagement, Healthcheck, Scope
from haibox.paths import Paths
from haibox.runtime.spec import ContainerSpec, ensure_workspace_ownership


@pytest.fixture
def spec(engagement: Engagement, paths: Paths) -> ContainerSpec:
    return ContainerSpec.from_engagement(engagement, paths)


def _mounts(args: list[str]) -> list[str]:
    return [args[index + 1] for index, value in enumerate(args) if value == "--mount"]


def test_create_args_have_the_security_shape(spec: ContainerSpec) -> None:
    args = spec.to_create_args()
    assert args[0] == "create"
    assert args[args.index("--name") + 1] == "haibox-demo"
    assert args[args.index("--hostname") + 1] == "haibox-demo"
    assert args[args.index("--network") + 1] == "haibox-demo-net"
    assert args[args.index("--user") + 1] == f"{spec.uid}:{spec.gid}"
    assert args[args.index("--workdir") + 1] == "/workspace"
    assert "--read-only" in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[args.index("--security-opt") + 1] == "no-new-privileges:true"
    assert args[args.index("--ipc") + 1] == "private"
    assert args[args.index("--restart") + 1] == "no"
    assert args[args.index("--init") : args.index("--init") + 1] == ["--init"]
    assert "--privileged" not in args
    assert "--pid" not in args
    assert "--device" not in args
    assert "--publish" not in args
    assert "-p" not in args
    assert "--volume" not in args
    assert "-v" not in args
    networks = [args[index + 1] for index, value in enumerate(args) if value == "--network"]
    assert "host" not in networks


def test_only_workspace_and_scope_are_mounted(spec: ContainerSpec) -> None:
    mounts = _mounts(spec.to_create_args())
    assert len(mounts) == 2
    assert f"source={spec.workspace},target=/workspace" in mounts[0]
    assert "readonly" not in mounts[0]
    assert f"source={spec.scope_file},target=/etc/haibox/scope.json,readonly" in mounts[1]


def test_environment_includes_reserved_values(spec: ContainerSpec) -> None:
    assert spec.environment["HAIBOX_ENGAGEMENT"] == "demo"
    assert spec.environment["HAIBOX_PROFILE"] == "web-security"
    assert spec.environment["HAIBOX_SCOPE_FILE"] == "/etc/haibox/scope.json"
    assert spec.environment["HOME"] == "/workspace/.home"
    assert spec.environment["TMPDIR"] == "/tmp"


def test_describe_does_not_include_secret_values(spec: ContainerSpec) -> None:
    described = spec.describe()
    assert described["read_only"] is True
    assert described["cap_drop"] == ["ALL"]
    assert described["no_new_privileges"] is True
    assert described["environment_keys"] == sorted(spec.environment)
    assert "environment" not in described


def test_unknown_capability_is_rejected(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, capabilities=["SYS_ADMIN"])


def test_root_user_is_rejected(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, uid=0)
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, gid=0)


def test_relative_paths_are_rejected(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, workspace=Path("relative"))
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, scope_file=Path("relative.json"))


def test_missing_scope_file_is_rejected(spec: ContainerSpec, tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, scope_file=tmp_path / "missing.json")


def test_symlink_workspace_is_rejected(spec: ContainerSpec, tmp_path: Path) -> None:
    link = tmp_path / "workspace-link"
    link.symlink_to(spec.workspace, target_is_directory=True)
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, workspace=link)


def test_comma_in_path_is_rejected(spec: ContainerSpec, tmp_path: Path) -> None:
    comma = tmp_path / "with,comma"
    comma.mkdir()
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, workspace=comma)


def test_managed_label_is_required(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, labels={})


def test_invalid_network_is_rejected(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, network="host")


def test_invalid_image_is_rejected(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, image="-privileged")


def test_from_engagement_copies_frozen_runtime(engagement: Engagement, paths: Paths) -> None:
    spec = ContainerSpec.from_engagement(engagement, paths)
    assert spec.image == engagement.image
    assert spec.network == engagement.runtime.network_name
    assert spec.uid == engagement.runtime.uid
    assert spec.gid == engagement.runtime.gid
    assert spec.capabilities == engagement.runtime.capabilities
    assert spec.labels["haibox.engagement"] == engagement.id
    assert spec.labels["haibox.managed"] == "true"


@pytest.mark.skipif(os.geteuid() == 0, reason="ownership checks are meaningless as root")
def test_workspace_ownership_check(spec: ContainerSpec) -> None:
    ensure_workspace_ownership(spec.workspace, os.getuid(), os.getgid())
    with pytest.raises(ValidationError):
        ensure_workspace_ownership(spec.workspace, os.getuid() + 1, os.getgid())


def test_workspace_ownership_requires_a_directory(spec: ContainerSpec, tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ensure_workspace_ownership(tmp_path / "missing", os.getuid(), os.getgid())


def test_healthcheck_flags_are_emitted(spec: ContainerSpec) -> None:
    health = Healthcheck(command="curl -fsS http://127.0.0.1/", interval="10s", retries=4)

    args = dataclasses.replace(spec, healthcheck=health).to_create_args()

    assert args[args.index("--health-cmd") + 1] == "curl -fsS http://127.0.0.1/"
    assert args[args.index("--health-interval") + 1] == "10s"
    assert args[args.index("--health-retries") + 1] == "4"


def test_no_health_flags_without_a_healthcheck(spec: ContainerSpec) -> None:
    assert "--health-cmd" not in spec.to_create_args()


def test_healthcheck_command_must_not_start_with_a_dash(spec: ContainerSpec) -> None:
    with pytest.raises(ValidationError, match="must not start with '-'"):
        dataclasses.replace(spec, healthcheck=Healthcheck(command="--flag"))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("command", ""),
        ("command", "line one\nline two"),
        ("interval", "0s"),
        ("interval", "10"),
        ("timeout", "2x"),
        ("retries", 0),
        ("retries", 11),
    ],
)
def test_invalid_healthcheck_fields_are_rejected(field: str, value: object) -> None:
    values: dict[str, object] = {"command": "true", "interval": "10s"}
    values[field] = value
    with pytest.raises(PydanticValidationError):
        Healthcheck(**values)  # type: ignore[arg-type]


def test_custom_tools_are_absent_when_not_initialized(
    engagement: Engagement, paths: Paths
) -> None:
    spec = ContainerSpec.from_engagement(engagement, paths)
    assert spec.custom_tools is None
    assert "HAIBOX_CUSTOM_TOOLS" not in spec.environment
    assert len(_mounts(spec.to_create_args())) == 2


def test_custom_tools_mount_is_read_only_and_on_path(
    engagement: Engagement, paths: Paths, tmp_path: Path
) -> None:
    from haibox.custom_tools import CUSTOM_TOOLS_BIN_CONTAINER_PATH, add_tool, initialize

    initialize(paths)
    source = tmp_path / "tool"
    source.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    add_tool(paths, "tool", source)

    spec = ContainerSpec.from_engagement(engagement, paths)
    args = spec.to_create_args()
    mounts = _mounts(args)

    rendered = paths.custom_tools_dir / "rendered" / engagement.profile
    assert spec.custom_tools == rendered
    assert len(mounts) == 3
    assert f"source={rendered},target=/opt/haibox/custom-tools,readonly" in mounts[2]
    assert spec.environment["HAIBOX_CUSTOM_TOOLS"] == "/opt/haibox/custom-tools"
    assert spec.environment["PATH"] == (
        f"{CUSTOM_TOOLS_BIN_CONTAINER_PATH}:"
        "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    assert spec.describe()["custom_tools"] == str(rendered)


def test_custom_tools_are_scoped_per_profile(
    engagement: Engagement, paths: Paths, tmp_path: Path
) -> None:
    from haibox.custom_tools import add_tool, initialize

    initialize(paths)
    web = tmp_path / "web-only"
    web.write_text("#!/bin/sh\necho web\n", encoding="utf-8")
    every = tmp_path / "everywhere"
    every.write_text("#!/bin/sh\necho all\n", encoding="utf-8")
    add_tool(paths, "webonly", web, profiles=["web-security"])
    add_tool(paths, "everywhere", every)

    web_spec = ContainerSpec.from_engagement(engagement, paths)
    assert web_spec.custom_tools is not None
    web_bin = web_spec.custom_tools / "bin"
    assert {item.name for item in web_bin.iterdir()} == {"webonly", "everywhere"}

    osint = EngagementManager(paths).create(
        "osint-run",
        name="OSINT run",
        scope=Scope(allowed=["10.10.20.7"]),
        uid=os.getuid(),
        gid=os.getgid(),
        profile_name="osint",
        set_current=False,
    )
    osint_spec = ContainerSpec.from_engagement(osint, paths)
    assert osint_spec.custom_tools is not None
    osint_bin = osint_spec.custom_tools / "bin"
    assert {item.name for item in osint_bin.iterdir()} == {"everywhere"}


def test_custom_tools_render_is_reused_when_unchanged(
    engagement: Engagement, paths: Paths, tmp_path: Path
) -> None:
    from haibox.custom_tools import add_tool, initialize, materialize_profile_tools

    initialize(paths)
    source = tmp_path / "tool"
    source.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    add_tool(paths, "tool", source)

    first = materialize_profile_tools(paths, engagement.profile)
    assert first is not None
    stamp = first.stat().st_mtime_ns
    second = materialize_profile_tools(paths, engagement.profile)
    assert second == first
    # An unchanged render is not rewritten, so read-only spec builds stay cheap.
    assert second.stat().st_mtime_ns == stamp

    add_tool(paths, "second", source, profiles=[engagement.profile])
    third = materialize_profile_tools(paths, engagement.profile)
    assert third is not None
    assert {item.name for item in (third / "bin").iterdir()} == {"tool", "second"}


def test_custom_tools_render_refuses_a_tampered_source(
    engagement: Engagement, paths: Paths, tmp_path: Path
) -> None:
    from haibox.custom_tools import add_tool, initialize, materialize_profile_tools

    initialize(paths)
    source = tmp_path / "tool"
    source.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    add_tool(paths, "tool", source)
    (paths.custom_tools_dir / "bin" / "tool").write_text("#!/bin/sh\necho pwned\n")

    # A tampered tool makes the whole directory unverified, so nothing is
    # rendered for any profile. The explicit gate turns that into an error.
    assert materialize_profile_tools(paths, engagement.profile) is None
    assert ContainerSpec.from_engagement(engagement, paths).custom_tools is None
    with pytest.raises(ConfigError, match="initialized but invalid"):
        require_custom_tools(paths)


def test_require_custom_tools_ignores_an_uninitialized_system(paths: Paths) -> None:
    require_custom_tools(paths)


def test_profile_without_tools_gets_no_mount(paths: Paths, tmp_path: Path) -> None:
    from haibox.custom_tools import add_tool, initialize

    initialize(paths)
    source = tmp_path / "web-only"
    source.write_text("#!/bin/sh\necho web\n", encoding="utf-8")
    add_tool(paths, "webonly", source, profiles=["web-security"])

    osint = EngagementManager(paths).create(
        "osint-run",
        name="OSINT run",
        scope=Scope(allowed=["10.10.20.7"]),
        uid=os.getuid(),
        gid=os.getgid(),
        profile_name="osint",
        set_current=False,
    )
    spec = ContainerSpec.from_engagement(osint, paths)
    assert spec.custom_tools is None
    assert "HAIBOX_CUSTOM_TOOLS" not in spec.environment
    assert "PATH" not in spec.environment
    assert len(_mounts(spec.to_create_args())) == 2


def test_custom_tools_path_must_be_a_real_directory(spec: ContainerSpec, tmp_path: Path) -> None:
    missing = tmp_path / "missing-tools"
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, custom_tools=missing)
    linked = tmp_path / "linked-tools"
    linked.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, custom_tools=linked)
    comma = tmp_path / "with,comma"
    comma.mkdir()
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, custom_tools=comma)
