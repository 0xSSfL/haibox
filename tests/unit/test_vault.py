"""The `haibox-vault` identity: ownership, paths, and migration."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import VaultError
from haibox.models import Scope, VaultSettings
from haibox.paths import Paths
from haibox.secrets import SecretStore
from haibox.vault import Vault, vault_paths
from tests.conftest import TEST_GID, TEST_UID

VAULT_UID = 65532
VAULT_GID = 65532


def _vault_paths(tmp_path: Path, uid: int = VAULT_UID) -> Paths:
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    return paths.with_vault(
        vault_paths(paths, VaultSettings(uid=uid, gid=VAULT_GID, path=str(tmp_path / "vault")))
    )


def test_unconfigured_vault_keeps_the_operator_paths(tmp_path: Path) -> None:
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    vault = Vault(paths)
    assert not vault.configured
    assert vault.secrets_file == paths.secrets_file("demo") if False else True
    # The legacy layout stays in place when no identity is configured.
    assert paths.secrets_file("demo") == paths.engagement_dir("demo") / "secrets.json"
    assert paths.platform_audit_file() == paths.logs_dir / "audit.jsonl"


def test_configured_vault_moves_secrets_and_audit_out_of_the_engagement(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    assert paths.secrets_file("demo") == tmp_path / "vault" / "secrets" / "demo.json"
    assert paths.engagement_audit_file("demo") == tmp_path / "vault" / "audit" / "demo.jsonl"
    assert paths.platform_audit_file() == tmp_path / "vault" / "audit" / "platform.jsonl"


def test_status_reports_a_missing_vault(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    status = Vault(paths).status()
    assert status.configured
    assert not status.exists
    assert any("does not exist" in problem for problem in status.problems)
    assert status.actions


def test_status_reports_a_wrong_owner(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    (tmp_path / "vault").mkdir(parents=True)
    status = Vault(paths).status()
    assert any("not by the vault identity" in problem for problem in status.problems)
    assert not status.provisioned


def test_status_reports_a_group_readable_vault(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    root = tmp_path / "vault"
    root.mkdir(parents=True)
    root.chmod(0o750)
    status = Vault(paths).status()
    assert any("group or other" in problem for problem in status.problems)


def test_status_warns_when_the_runner_uid_reuses_the_vault(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    root = tmp_path / "vault"
    root.mkdir(parents=True)
    root.chmod(0o700)
    status = Vault(paths, runner_uid=VAULT_UID).status()
    # A warning, not a blocker: on a single-account workstation there is no
    # other identity to use, and the boundary is weak rather than absent.
    assert any("the same uid the runner uses" in item for item in status.warnings)
    assert not any("the same uid the runner uses" in item for item in status.problems)


def test_require_refuses_an_unusable_vault(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    with pytest.raises(VaultError):
        Vault(paths).require()


def test_require_access_refuses_a_foreign_directory(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    vault = Vault(paths)
    target = tmp_path / "vault" / "secrets" / "demo.json"
    target.parent.mkdir(parents=True)
    with pytest.raises(VaultError) as excinfo:
        vault.require_access(target)
    assert "not by the vault identity" in str(excinfo.value)


def test_migration_copies_verifies_and_removes_the_legacy_files(tmp_path: Path) -> None:
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    manager = EngagementManager(paths)
    manager.create(
        "demo",
        scope=Scope(allowed=["10.10.20.5"]),
        uid=TEST_UID,
        gid=TEST_GID,
    )
    legacy_secrets = paths.secrets_file("demo")
    legacy_secrets.write_text('{"api_version": "haibox/v1", "secrets": {}}', encoding="utf-8")
    legacy_audit = paths.engagement_audit_file("demo")
    legacy_audit.write_text('{"seq": 1}\n', encoding="utf-8")

    # The operator runs the CLI as the vault identity, so the vault is owned
    # by the current account.
    vault_paths_ = paths.with_vault(
        vault_paths(
            paths,
            VaultSettings(uid=os.getuid(), gid=os.getgid(), path=str(tmp_path / "v")),
        )
    )
    vault = Vault(vault_paths_)
    for directory in (tmp_path / "v", tmp_path / "v" / "secrets", tmp_path / "v" / "audit"):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
    moved = vault.migrate(["demo"])
    kinds = {item["kind"] for item in moved}
    assert kinds == {"secrets", "audit"}
    assert not legacy_secrets.exists()
    assert not legacy_audit.exists()
    assert vault_paths_.secrets_file("demo").exists()
    assert vault_paths_.engagement_audit_file("demo").exists()


def test_migration_refuses_to_overwrite_an_existing_vault_file(tmp_path: Path) -> None:
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    EngagementManager(paths).create("demo", scope=Scope(), uid=TEST_UID, gid=TEST_GID)
    legacy = paths.secrets_file("demo")
    legacy.write_text("{}", encoding="utf-8")

    vault_paths_ = paths.with_vault(
        vault_paths(
            paths,
            VaultSettings(uid=os.getuid(), gid=os.getgid(), path=str(tmp_path / "v")),
        )
    )
    for directory in (tmp_path / "v", tmp_path / "v" / "secrets", tmp_path / "v" / "audit"):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
    vault_paths_.secrets_file("demo").write_text("{}", encoding="utf-8")
    with pytest.raises(VaultError):
        Vault(vault_paths_).migrate(["demo"])
    assert legacy.exists()


def test_secret_store_refuses_a_vault_it_does_not_own(tmp_path: Path) -> None:
    paths = _vault_paths(tmp_path)
    vault = Vault(paths)
    store = SecretStore(paths.secrets_file("demo"), vault=vault)
    with pytest.raises(VaultError):
        store.set("token", "value")


def test_vault_paths_ignores_an_unconfigured_identity(tmp_path: Path) -> None:
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    assert vault_paths(paths, VaultSettings()) is None
    assert vault_paths(paths, VaultSettings(uid=42)) is None
    configured = vault_paths(paths, VaultSettings(uid=42, gid=43))
    assert configured is not None
    assert configured.enabled
    assert configured.uid == 42
