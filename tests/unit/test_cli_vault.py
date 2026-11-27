"""The `haibox vault` command surface."""

from __future__ import annotations

import json

import yaml

from haibox.models import VaultSettings
from haibox.paths import Paths
from tests.conftest import invoke


def _write_config(paths: Paths, vault: VaultSettings) -> None:
    paths.config_dir.mkdir(parents=True, exist_ok=True)
    payload = {"api_version": "haibox/v1", "vault": vault.model_dump(mode="json")}
    paths.config_file.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def test_vault_status_reports_an_unconfigured_vault(cli_runner, paths: Paths, cli) -> None:
    del cli
    result = invoke(cli_runner, paths, "vault", "status")
    assert result.exit_code == 0
    assert "not configured" in result.output


def test_vault_status_reports_the_configured_identity(cli_runner, paths: Paths, cli) -> None:
    del cli
    _write_config(paths, VaultSettings(uid=65532, gid=65532, path=str(paths.config_dir / "vault")))
    result = invoke(cli_runner, paths, "--json", "vault", "status")
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["configured"] is True
    assert payload["provisioned"] is False
    assert any("does not exist" in problem for problem in payload["problems"])


def test_vault_init_refuses_without_an_identity(cli_runner, paths: Paths, cli) -> None:
    del cli
    result = invoke(cli_runner, paths, "vault", "init")
    assert result.exit_code == 1
    assert "not configured" in str(result.exception)


def test_vault_migrate_refuses_without_an_identity(cli_runner, paths: Paths, cli) -> None:
    del cli
    result = invoke(cli_runner, paths, "vault", "migrate")
    assert result.exit_code == 1
    assert "not configured" in str(result.exception)
