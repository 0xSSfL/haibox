"""Finding persistence and CLI provenance tests."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from haibox.audit import AuditLog
from haibox.commandlog import COMMAND_EVENT, CommandLog
from haibox.errors import FindingsError
from haibox.evidence import EvidenceStore
from haibox.findings import Finding, FindingStore
from tests.conftest import invoke


def test_finding_round_trip_and_repeat_manifest_validation(tmp_path: Path) -> None:
    store = FindingStore(tmp_path / "engagement")
    finding = store.add(
        "Recorded finding",
        severity="high",
        description="Notes",
        evidence_ids=["ev-record"],
        command_id="cmd-000001-00000000",
        recommendation="Apply the change.",
    )
    assert re.fullmatch(r"finding-000001-[0-9a-f]{8}", finding.id)
    assert finding.created_at == finding.updated_at
    before = store.manifest_path.stat()
    assert before.st_mode & 0o777 == 0o600
    contents = store.manifest_path.read_bytes()

    reopened = FindingStore(store.root)
    assert reopened.get(finding.id) == finding
    assert reopened.list(severity="high", status="open") == [finding]
    assert reopened.list(severity="low") == []
    assert reopened.list(status="fixed") == []
    assert store.manifest_path.read_bytes() == contents
    assert store.manifest_path.stat().st_mtime_ns == before.st_mtime_ns
    with pytest.raises(ValidationError, match="frozen"):
        finding.id = "finding-000002-12345678"
    with pytest.raises(ValidationError, match="unexpected"):
        Finding.model_validate({**finding.model_dump(), "unexpected": True})


@pytest.mark.parametrize("title", ["", " \t", "first\nsecond", "last\n", "a" * 201])
def test_invalid_finding_title_is_rejected(tmp_path: Path, title: str) -> None:
    store = FindingStore(tmp_path)
    with pytest.raises(FindingsError, match="title"):
        store.add(title, severity="low")
    assert not store.manifest_path.exists()


def test_status_transitions_and_removal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = FindingStore(tmp_path)
    created_at = datetime(2026, 1, 1, tzinfo=UTC)
    confirmed_at = datetime(2026, 1, 2, tzinfo=UTC)
    monkeypatch.setattr("haibox.findings.utc_now", lambda: created_at)
    finding = store.add("Original", severity="medium")
    monkeypatch.setattr("haibox.findings.utc_now", lambda: confirmed_at)

    confirmed = store.update_status(finding.id, "confirmed")
    assert confirmed == store.get(finding.id)
    assert confirmed.status == "confirmed"
    assert confirmed.created_at == created_at
    assert confirmed.updated_at == confirmed_at
    assert confirmed.id == finding.id
    assert store.update_status(finding.id, "confirmed") == confirmed
    assert store.update_status(finding.id, "fixed").status == "fixed"
    assert store.update_status(finding.id, "false_positive").status == "false_positive"
    with pytest.raises(FindingsError, match="invalid finding status"):
        store.update_status(finding.id, "other")

    store.remove(finding.id)
    assert store.list() == []
    for operation in (store.get, store.remove):
        with pytest.raises(FindingsError, match="finding not found"):
            operation(finding.id)
    with pytest.raises(FindingsError, match="finding not found"):
        store.update_status(finding.id, "open")
    assert store.add("Another", severity="info").id.startswith("finding-000002-")


def test_failed_atomic_rewrite_preserves_previous_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FindingStore(tmp_path)
    finding = store.add("Original", severity="info")
    before = store.manifest_path.read_bytes()
    replace = Path.replace

    def fail_replace(source: Path, target: Path) -> None:
        assert source != target
        assert source.parent == target.parent
        assert source.stat().st_mode & 0o777 == 0o600
        assert json.loads(source.read_bytes())["entries"][0]["status"] == "fixed"
        assert target.read_bytes() == before
        raise OSError("simulated replace failure")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_replace)
        with pytest.raises(FindingsError, match="simulated replace failure"):
            store.update_status(finding.id, "fixed")

    assert store.get(finding.id) == finding
    assert list(tmp_path.iterdir()) == [store.manifest_path]
    with store.manifest_path.open("rb") as old_file:
        assert store.update_status(finding.id, "fixed").status == "fixed"
        assert old_file.read() == before
    assert Path.replace is replace
    assert store.manifest_path.stat().st_mode & 0o777 == 0o600


def test_concurrent_writes_keep_all_findings(tmp_path: Path) -> None:
    def add(index: int) -> Finding:
        return FindingStore(tmp_path).add(f"Finding {index}", severity="info")

    with ThreadPoolExecutor(max_workers=4) as pool:
        entries = list(pool.map(add, range(8)))
    assert {entry.id for entry in entries} == {entry.id for entry in FindingStore(tmp_path).list()}


def test_rejects_symlinked_root_and_manifest(tmp_path: Path) -> None:
    root = tmp_path / "linked-root"
    root.symlink_to(tmp_path / "missing", target_is_directory=True)
    store = FindingStore(root)
    with pytest.raises(FindingsError, match="directory must not be a symbolic link"):
        store.list()
    with pytest.raises(FindingsError, match="directory must not be a symbolic link"):
        store.add("New", severity="low")

    store = FindingStore(tmp_path)
    target = tmp_path / "missing"
    store.manifest_path.symlink_to(target)
    with pytest.raises(FindingsError, match="manifest must not be a symbolic link"):
        store.list()
    with pytest.raises(FindingsError, match="manifest must not be a symbolic link"):
        store.add("New", severity="low")
    assert not target.exists()


def test_rejects_invalid_manifest_without_replacing_it(tmp_path: Path) -> None:
    store = FindingStore(tmp_path)
    store.manifest_path.write_text('{"entries":{}}', encoding="utf-8")
    before = store.manifest_path.read_bytes()
    with pytest.raises(FindingsError, match="cannot read findings manifest"):
        store.list()
    with pytest.raises(FindingsError, match="cannot read findings manifest"):
        store.add("New", severity="low")
    assert store.manifest_path.read_bytes() == before


def test_finding_cli_lifecycle(prepared_paths, engagement, cli_runner, cli, tmp_path: Path) -> None:
    audit = AuditLog(prepared_paths.engagement_audit_file("demo"))
    command = CommandLog(prepared_paths.commands_file("demo")).append(
        engagement="demo",
        container="haibox-demo",
        argv=["true"],
        action_class="command",
        exit_code=0,
    )
    audit.append(
        COMMAND_EVENT,
        engagement="demo",
        data={"command_id": command.id, "command_hash": command.hash},
    )
    evidence_store = EvidenceStore(prepared_paths.evidence_dir("demo"))
    source = tmp_path / "capture.txt"
    source.write_text("capture", encoding="utf-8")
    first = evidence_store.add(source, command_id=command.id)
    second = evidence_store.add(source, command_id=command.id, note="second capture")

    added = invoke(
        cli_runner,
        prepared_paths,
        "report",
        "finding",
        "add",
        "Recorded finding",
        "--severity",
        "high",
        "--description",
        "Notes",
        "--evidence",
        first.id,
        "--evidence",
        second.id,
        "--command-id",
        command.id,
        "--recommendation",
        "Apply the change.",
        "--status",
        "confirmed",
        "--engagement",
        "demo",
        "--json",
    )
    assert added.exit_code == 0, added.exception
    finding = json.loads(added.output)
    finding_id = finding["id"]
    assert finding["status"] == "confirmed"
    assert finding["description"] == "Notes"
    assert finding["recommendation"] == "Apply the change."
    assert finding["command_id"] == command.id
    assert finding["evidence_ids"] == [first.id, second.id]
    assert audit.read()[-1]["event"] == "finding.added"
    assert audit.read()[-1]["data"]["id"] == finding_id

    before_list = audit.read()
    listed = invoke(
        cli_runner,
        prepared_paths,
        "--json",
        "report",
        "finding",
        "list",
        "--severity",
        "high",
        "--status",
        "confirmed",
    )
    assert listed.exit_code == 0, listed.exception
    assert json.loads(listed.output) == [finding]
    filtered = invoke(
        cli_runner,
        prepared_paths,
        "report",
        "finding",
        "list",
        "--status",
        "open",
        "--json",
    )
    assert filtered.exit_code == 0, filtered.exception
    assert json.loads(filtered.output) == []
    assert audit.read() == before_list

    changed = invoke(cli_runner, prepared_paths, "report", "finding", "status", finding_id, "fixed")
    assert changed.exit_code == 0, changed.exception
    assert audit.read()[-1]["event"] == "finding.status_changed"
    assert audit.read()[-1]["data"] == {"id": finding_id, "status": "fixed"}
    store = FindingStore(prepared_paths.findings_file("demo").parent)
    assert store.get(finding_id).status == "fixed"

    canceled = invoke(
        cli_runner,
        prepared_paths,
        "report",
        "finding",
        "rm",
        finding_id,
        input_text="n\n",
    )
    assert canceled.exit_code == 1
    assert store.get(finding_id).status == "fixed"
    assert audit.read()[-1]["event"] == "finding.status_changed"

    removed = invoke(cli_runner, prepared_paths, "report", "finding", "rm", finding_id, "--yes")
    assert removed.exit_code == 0, removed.exception
    assert audit.read()[-1]["event"] == "finding.removed"
    assert audit.read()[-1]["data"] == {"id": finding_id}
    assert store.list() == []
    assert audit.verify().valid


@pytest.mark.parametrize(
    ("option", "kind"), [("--evidence", "evidence"), ("--command-id", "command")]
)
def test_finding_cli_rejects_unknown_references(
    prepared_paths, engagement, cli_runner, cli, option: str, kind: str
) -> None:
    audit = AuditLog(prepared_paths.engagement_audit_file("demo"))
    before = audit.read()
    result = invoke(
        cli_runner,
        prepared_paths,
        "report",
        "finding",
        "add",
        "Recorded finding",
        "--severity",
        "high",
        option,
        "missing-id",
    )
    assert result.exit_code == 1
    assert isinstance(result.exception, FindingsError)
    assert f"unknown {kind} id: missing-id" in str(result.exception)
    assert not prepared_paths.findings_file("demo").exists()
    assert audit.read() == before
