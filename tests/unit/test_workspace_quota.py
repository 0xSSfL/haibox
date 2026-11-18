"""Workspace disk quotas: parsing, the container shape, and the host bound."""

from __future__ import annotations

from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import ValidationError
from haibox.models import Scope
from haibox.runtime.spec import ContainerSpec, quota_bytes, workspace_usage


def _spec(tmp_path: Path, **overrides: object) -> ContainerSpec:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    scope = tmp_path / "scope.json"
    scope.write_text('{"api_version": "haibox/v1", "allowed": []}', encoding="utf-8")
    defaults: dict[str, object] = {
        "image": "haibox/core:0.1.0",
        "name": "haibox-demo",
        "network": "haibox-demo-net",
        "workspace": workspace,
        "scope_file": scope,
        "uid": 1000,
        "gid": 1000,
        "cpus": 1.0,
        "memory": "512m",
        "pids_limit": 128,
        "labels": {"haibox.managed": "true"},
    }
    defaults.update(overrides)
    return ContainerSpec(**defaults)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("512m", 512 * 1024**2),
        ("2g", 2 * 1024**3),
        ("1073741824", 1073741824),
        ("64k", 64 * 1024),
    ],
)
def test_quota_bytes_parses_docker_sizes(value: str, expected: int) -> None:
    assert quota_bytes(value) == expected


def test_quota_bytes_rejects_nonsense() -> None:
    with pytest.raises(ValidationError):
        quota_bytes("lots")


def test_the_default_shape_has_no_quota(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    assert spec.workspace_quota == ""
    assert "--storage-opt" not in spec.to_create_args()


def test_a_quota_becomes_a_storage_option(tmp_path: Path) -> None:
    spec = _spec(tmp_path, workspace_quota="2g")
    args = spec.to_create_args()
    assert "--storage-opt" in args
    assert args[args.index("--storage-opt") + 1] == "size=2g"
    assert spec.describe()["workspace_quota"] == "2g"


def test_an_invalid_quota_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        _spec(tmp_path, workspace_quota="2 gigabytes")


def test_a_workspace_over_the_quota_is_refused(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"x" * 4096)
    (workspace / "payload.bin").write_bytes(b"x" * 4096)
    with pytest.raises(ValidationError) as excinfo:
        _spec(tmp_path, workspace_quota="1k")
    assert "over the" in str(excinfo.value)


def test_workspace_usage_counts_the_tree(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "nested").mkdir(parents=True)
    (workspace / "nested" / "file.bin").write_bytes(b"x" * 8192)
    assert workspace_usage(workspace) >= 8192


def test_the_engagement_freezes_the_quota(tmp_path: Path) -> None:
    from haibox.paths import Paths

    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    engagement = EngagementManager(paths).create(
        "demo",
        scope=Scope(allowed=["10.10.20.5"]),
        uid=1000,
        gid=1000,
        workspace_quota="1g",
    )
    assert engagement.runtime.workspace_quota == "1g"
    spec = ContainerSpec.from_engagement(engagement, paths)
    assert spec.workspace_quota == "1g"
    assert "size=1g" in spec.to_create_args()
