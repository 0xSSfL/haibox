"""Workspace disk quotas: parsing, the refusal, and the host accounting.

The workspace is an independently bind-mounted host directory, so neither
Docker's writable-layer ``--storage-opt size=`` nor a start-time size check
bounds it while a runner is writing.  PR #23 therefore does **not** claim a
strict workspace quota: a requested quota is refused, and the missing
enforcement is tracked as a release blocker.  These tests pin that decision so
the misleading storage-opt behaviour cannot come back unnoticed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import EngagementError, ValidationError
from haibox.models import Scope
from haibox.runtime.spec import ContainerSpec, quota_bytes, workspace_usage
from tests.conftest import TEST_GID, TEST_UID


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


def test_the_default_shape_has_no_storage_option(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    assert spec.workspace_quota == ""
    assert "--storage-opt" not in spec.to_create_args()


def test_a_requested_workspace_quota_is_refused_not_downgraded(tmp_path: Path) -> None:
    """The bind-mounted workspace is not bounded, so the request must fail."""

    with pytest.raises(ValidationError) as excinfo:
        _spec(tmp_path, workspace_quota="2g")
    message = str(excinfo.value)
    assert "not enforced" in message
    assert "bind mount" in message


def test_the_engagement_refuses_the_quota_before_creating_anything(tmp_path: Path) -> None:
    from haibox.paths import Paths

    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    with pytest.raises(EngagementError) as excinfo:
        EngagementManager(paths).create(
            "demo",
            scope=Scope(allowed=["10.10.20.5"]),
            uid=TEST_UID,
            gid=TEST_GID,
            workspace_quota="1g",
        )
    assert "not enforced" in str(excinfo.value)
    assert not paths.engagement_dir("demo").exists()


def test_an_engagement_without_a_quota_never_emits_a_storage_option(tmp_path: Path) -> None:
    from haibox.paths import Paths

    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    engagement = EngagementManager(paths).create(
        "demo",
        scope=Scope(allowed=["10.10.20.5"]),
        uid=TEST_UID,
        gid=TEST_GID,
    )
    spec = ContainerSpec.from_engagement(engagement, paths)
    assert "--storage-opt" not in spec.to_create_args()


def test_workspace_usage_counts_the_tree(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "nested").mkdir(parents=True)
    (workspace / "nested" / "file.bin").write_bytes(b"x" * 8192)
    assert workspace_usage(workspace) >= 8192
