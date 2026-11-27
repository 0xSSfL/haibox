"""Workspace usage and evidence retention (B3)."""

from __future__ import annotations

import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.errors import EvidenceError
from haibox.evidence import EvidenceStore
from haibox.paths import Paths
from haibox.retention import gib, prune_evidence, stale_evidence, usage
from haibox.utils.time import iso_now, utc_now
from tests.conftest import invoke
from tests.fakes import FakeRuntime


def _events(paths: Paths, engagement_id: str = "demo") -> list[str]:
    return [
        entry["event"]
        for entry in AuditLog(paths.engagement_audit_file(engagement_id)).read()
    ]


def _age_evidence(store: EvidenceStore, evidence_id: str, days: int) -> None:
    """Rewrite one manifest entry's timestamp into the past."""

    payload = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    stamp = (utc_now() - timedelta(days=days)).isoformat(timespec="milliseconds")
    for entry in payload["entries"]:
        if entry["id"] == evidence_id:
            entry["added_at"] = stamp
    store.manifest_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _add_evidence(store: EvidenceStore, tmp_path: Path, name: str) -> str:
    source = tmp_path / name
    source.write_text(f"content of {name}", encoding="utf-8")
    return store.add(source, tags=["scan"]).id


def test_usage_measures_each_area(paths: Paths, engagement) -> None:
    workspace = paths.workspace_dir("demo")
    (workspace / "notes").mkdir(parents=True, exist_ok=True)
    (workspace / "notes" / "a.txt").write_text("x" * 100, encoding="utf-8")
    reports = paths.reports_dir("demo")
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "r.md").write_text("y" * 50, encoding="utf-8")

    report = usage(paths, "demo")
    areas = {area.name: area for area in report.areas}

    assert areas["workspace"].bytes == 100
    assert areas["reports"].bytes == 50
    assert areas["workspace"].files == 1
    # The audit log already exists (creation is audited), so only the two files
    # written here are counted on top of it.
    assert report.bytes == 150 + areas["audit log"].bytes
    assert report.files == 2 + areas["audit log"].files
    assert report.as_dict()["areas"][0]["name"] == "workspace"


def test_usage_does_not_follow_links_out_of_the_workspace(
    paths: Paths, engagement, tmp_path: Path
) -> None:
    host_dir = tmp_path / "host-only"
    host_dir.mkdir()
    (host_dir / "big.bin").write_bytes(b"z" * 4096)
    workspace = paths.workspace_dir("demo")
    (workspace / "linked").symlink_to(host_dir)
    (workspace / "real.txt").write_text("r" * 10, encoding="utf-8")

    areas = {area.name: area for area in usage(paths, "demo").areas}

    # Only the real file is counted; the linked host directory is not walked.
    assert areas["workspace"].files == 1
    assert areas["workspace"].bytes == 10


def test_a_symlinked_area_root_is_not_followed(paths: Paths, engagement, tmp_path: Path) -> None:
    host_dir = tmp_path / "host-only"
    host_dir.mkdir()
    (host_dir / "big.bin").write_bytes(b"z" * 8192)
    workspace = paths.workspace_dir("demo")
    # Replace the workspace itself with a link to a host directory.
    shutil.rmtree(workspace)
    workspace.symlink_to(host_dir)

    areas = {area.name: area for area in usage(paths, "demo").areas}

    assert areas["workspace"].bytes == 0
    assert areas["workspace"].files == 1


def test_usage_of_an_empty_engagement_is_zero(paths: Paths, engagement) -> None:
    report = usage(paths, "demo")
    # The audit log exists (creation is audited), everything else is empty.
    assert report.bytes < 4096
    assert all(area.files >= 0 for area in report.areas)


def test_stale_evidence_selects_by_age_and_tag(paths: Paths, tmp_path: Path, engagement) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    old = _add_evidence(store, tmp_path, "old.txt")
    fresh = _add_evidence(store, tmp_path, "fresh.txt")
    _age_evidence(store, old, days=10)

    stale = stale_evidence(store, older_than_days=5)
    assert [entry.id for entry in stale] == [old]
    assert all(entry.id != fresh for entry in stale)

    assert stale_evidence(store, older_than_days=5, tags=["nonexistent"]) == []
    assert [entry.id for entry in stale_evidence(store, older_than_days=5, tags=["scan"])] == [old]
    assert stale_evidence(store, older_than_days=30) == []


def test_stale_evidence_rejects_a_blank_tag(paths: Paths, engagement) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))

    # A blank tag would silently widen the selection to every entry.
    with pytest.raises(Exception, match="must not be empty"):
        stale_evidence(store, older_than_days=1, tags=[""])


def test_prune_records_the_intent_before_deleting(
    cli_runner: CliRunner, paths: Paths, engagement
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    source_dir = paths.data_dir / "src"
    source_dir.mkdir(parents=True, exist_ok=True)
    evidence_id = _add_evidence(store, source_dir, "scan.log")
    _age_evidence(store, evidence_id, days=40)

    result = invoke(
        cli_runner, paths, "evidence", "prune", "--older-than", "30", "--apply", "--yes"
    )

    assert result.exit_code == 0, result.output
    events = _events(paths)
    assert events.index("evidence.prune_started") < events.index("evidence.pruned")
    started = [
        entry
        for entry in AuditLog(paths.engagement_audit_file("demo")).read()
        if entry["event"] == "evidence.prune_started"
    ][0]
    assert started["data"]["entries"][0]["id"] == evidence_id


def test_a_partial_prune_records_the_deletions_that_happened(
    cli_runner: CliRunner, paths: Paths, engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    source_dir = paths.data_dir / "src"
    source_dir.mkdir(parents=True, exist_ok=True)
    first = _add_evidence(store, source_dir, "one.log")
    second = _add_evidence(store, source_dir, "two.log")
    _age_evidence(store, first, days=40)
    _age_evidence(store, second, days=40)

    original = EvidenceStore.remove
    calls = {"n": 0}

    def failing_remove(self: EvidenceStore, evidence_id: str) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise EvidenceError("simulated manifest failure")
        original(self, evidence_id)

    monkeypatch.setattr(EvidenceStore, "remove", failing_remove)

    result = invoke(
        cli_runner, paths, "evidence", "prune", "--older-than", "30", "--apply", "--yes"
    )

    assert result.exit_code != 0
    events = [
        entry
        for entry in AuditLog(paths.engagement_audit_file("demo")).read()
        if entry["event"].startswith("evidence.prune")
    ]
    assert [entry["event"] for entry in events] == [
        "evidence.prune_started",
        "evidence.prune_failed",
    ]
    # The intent lists both candidates; the outcome names the one that left.
    assert len(events[0]["data"]["entries"]) == 2
    assert [item["id"] for item in events[1]["data"]["entries"]] == [first]


def test_stale_evidence_rejects_a_zero_window(paths: Paths, engagement) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    with pytest.raises(Exception, match="at least 1"):
        stale_evidence(store, older_than_days=0)


def test_prune_removes_files_and_keeps_the_store_valid(
    paths: Paths, tmp_path: Path, engagement
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    old = _add_evidence(store, tmp_path, "old.txt")
    kept = _add_evidence(store, tmp_path, "fresh.txt")
    _age_evidence(store, old, days=10)

    candidates = stale_evidence(store, older_than_days=5)
    removed = prune_evidence(store, candidates)

    assert [item.id for item in removed] == [old]
    assert removed[0].sha256
    assert removed[0].size > 0
    assert store.get(kept)
    assert store.verify().valid
    assert not store.path_for(store.get(kept)).is_symlink()


def test_prune_cli_is_a_dry_run_by_default(
    cli_runner: CliRunner, paths: Paths, tmp_path: Path, engagement, cli: FakeRuntime
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    old = _add_evidence(store, tmp_path, "old.txt")
    _age_evidence(store, old, days=10)

    result = invoke(cli_runner, paths, "evidence", "prune", "--older-than", "5")

    assert result.exit_code == 0, result.output
    assert "dry run" in result.output
    assert store.get(old)
    assert "evidence.prune_previewed" in _events(paths)
    assert "evidence.pruned" not in _events(paths)


def test_prune_cli_deletes_when_applied(
    cli_runner: CliRunner, paths: Paths, tmp_path: Path, engagement, cli: FakeRuntime
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    old = _add_evidence(store, tmp_path, "old.txt")
    _age_evidence(store, old, days=10)
    digest = store.get(old).sha256

    result = invoke(
        cli_runner, paths, "evidence", "prune", "--older-than", "5", "--apply", "--yes"
    )

    assert result.exit_code == 0, result.output
    assert store.list() == []
    assert store.verify().valid
    audit = AuditLog(paths.engagement_audit_file("demo")).read()
    pruned = [entry for entry in audit if entry["event"] == "evidence.pruned"]
    assert len(pruned) == 1
    recorded = pruned[0]["data"]["entries"]
    assert recorded[0]["sha256"] == digest
    assert recorded[0]["id"] == old


def test_prune_cli_honours_the_confirmation(
    cli_runner: CliRunner, paths: Paths, tmp_path: Path, engagement, cli: FakeRuntime
) -> None:
    store = EvidenceStore(paths.evidence_dir("demo"))
    old = _add_evidence(store, tmp_path, "old.txt")
    _age_evidence(store, old, days=10)

    result = invoke(
        cli_runner,
        paths,
        "evidence",
        "prune",
        "--older-than",
        "5",
        "--apply",
        input_text="n\n",
    )

    assert result.exit_code != 0
    assert store.get(old)
    assert "evidence.pruned" not in _events(paths)


def test_usage_cli_reports_totals(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    (paths.workspace_dir("demo") / "big.bin").write_bytes(b"z" * 2048)

    result = invoke(cli_runner, paths, "engagement", "usage", "--json")

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["bytes"] >= 2048
    assert payload["over_limit"] is False
    assert "engagement.usage_checked" in _events(paths)


def test_usage_cli_fails_over_the_limit(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    (paths.workspace_dir("demo") / "big.bin").write_bytes(b"z" * 4096)

    result = invoke(
        cli_runner, paths, "engagement", "usage", "--max-workspace-gb", "0.000001"
    )

    assert result.exit_code == 1
    assert "over" in result.output.lower()


def test_usage_cli_states_that_no_quota_is_enforced(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "engagement", "usage")

    assert result.exit_code == 0
    assert "does not enforce" in result.output


def test_gib_is_gibibytes() -> None:
    assert gib(1024**3) == 1.0
    assert gib(0) == 0.0
    assert iso_now()
