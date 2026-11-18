"""The egress proxy specification.

The specification is the only place that decides how the proxy container is
shaped, so the tests here are the contract: the proxy is not privileged, it
publishes no port, it mounts only the scope file and the platform package
read-only, and it runs as a non-root user on the engagement network.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import EngagementError, ValidationError
from haibox.models import Scope
from haibox.paths import Paths
from haibox.runtime.egress_spec import EgressProxySpec

UID = 1000
GID = 1000


@pytest.fixture
def spec(tmp_path: Path) -> EgressProxySpec:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text('{"allowed": ["10.10.20.5"]}\n', encoding="utf-8")
    package = tmp_path / "haibox"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    return EgressProxySpec(
        engagement_id="demo",
        network="haibox-demo-net",
        egress_network="haibox-demo-net-egress",
        scope_file=scope_file,
        package_root=package,
        uid=UID,
        gid=GID,
    )


def test_names_follow_the_engagement(spec: EgressProxySpec) -> None:
    assert spec.name == "haibox-egress-demo"
    assert spec.egress_network == "haibox-demo-net-egress"
    assert spec.url == "http://haibox-egress-demo:3129"


def test_create_args_are_deny_by_default(spec: EgressProxySpec) -> None:
    args = spec.to_create_args()
    joined = " ".join(args)

    assert "--publish" not in joined and "-p" not in args
    assert "--privileged" not in joined
    assert "--cap-add" not in args
    assert "--cap-drop" in args and "ALL" in args
    assert "--device" not in args
    assert "--network" in args and spec.network in args
    assert "--read-only" in args
    assert "no-new-privileges:true" in joined
    assert f"--user\n{UID}:{GID}" in joined or f"{UID}:{GID}" in args
    assert "haibox.managed=true" in args
    assert "haibox.kind=egress-proxy" in args


def test_only_the_scope_file_and_the_package_are_mounted(spec: EgressProxySpec) -> None:
    mounts = [arg for arg in spec.to_create_args() if arg.startswith("type=bind")]
    assert len(mounts) == 2
    assert any(mount.endswith("target=/etc/haibox/scope.json,readonly") for mount in mounts)
    assert any(mount.endswith("target=/opt/haibox/haibox,readonly") for mount in mounts)
    for mount in mounts:
        assert "/workspace" not in mount


def test_the_proxy_is_created_on_the_engagement_network(spec: EgressProxySpec) -> None:
    args = spec.to_create_args()
    index = args.index("--network")
    assert args[index + 1] == spec.network


def test_the_egress_segment_is_a_separate_network(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text("{}", encoding="utf-8")
    package = tmp_path / "haibox"
    package.mkdir()
    with pytest.raises(ValidationError):
        EgressProxySpec(
            engagement_id="demo",
            network="haibox-demo-net",
            egress_network="haibox-demo-net",
            scope_file=scope_file,
            package_root=package,
            uid=UID,
            gid=GID,
        )


@pytest.mark.parametrize(
    "change",
    [
        {"uid": 0},
        {"gid": 0},
        {"port": 80},
        {"port": 70000},
        {"image": "-bad"},
        {"network": "nope"},
        {"egress_network": "nope"},
    ],
)
def test_invalid_shapes_are_refused(spec: EgressProxySpec, change: dict[str, object]) -> None:
    import dataclasses

    with pytest.raises(ValidationError):
        dataclasses.replace(spec, **change)


def test_a_symlinked_scope_file_is_refused(spec: EgressProxySpec, tmp_path: Path) -> None:
    import dataclasses

    link = tmp_path / "link.json"
    link.symlink_to(spec.scope_file)
    with pytest.raises(ValidationError):
        dataclasses.replace(spec, scope_file=link)


def test_from_engagement_uses_the_engagement_network(paths: Paths) -> None:
    manager = EngagementManager(paths)
    engagement = manager.create(
        "demo",
        scope=Scope(allowed=["10.10.20.5"]),
        uid=UID,
        gid=GID,
        egress_proxy=True,
        network_mode="scoped",
    )
    built = EgressProxySpec.from_engagement(engagement, paths)
    assert built.engagement_id == "demo"
    assert built.network == engagement.runtime.network_name
    assert built.egress_network == f"{engagement.runtime.network_name}-egress"
    assert built.scope_file == paths.scope_file("demo")
    assert built.package_root.is_dir()
    assert (built.package_root / "__init__.py").is_file()
    assert built.uid == UID and built.gid == GID


def test_a_non_scoped_engagement_refuses_the_proxy(paths: Paths) -> None:
    manager = EngagementManager(paths)
    with pytest.raises(EngagementError):
        manager.create(
            "demo",
            scope=Scope(allowed=["10.10.20.5"]),
            uid=UID,
            gid=GID,
            egress_proxy=True,
        )
