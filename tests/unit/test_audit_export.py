"""SIEM-shaped audit export tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.errors import HAIBOXError
from haibox.exports import EXPORT_FORMAT, export_chain
from haibox.paths import Paths
from tests.conftest import invoke


def _rows(text: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def test_empty_export_is_valid(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    assert export_chain(audit) == ""


def test_export_contains_verified_rows_and_hashes(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    first = audit.append("engagement.created", engagement="demo", data={"profile": "core"})
    second = audit.append("scope.bound", engagement="demo", data={"hash": "abc"})
    rows = _rows(export_chain(audit, source="demo"))
    assert len(rows) == 2
    assert all(row["format"] == EXPORT_FORMAT for row in rows)
    assert all(row["kind"] == "audit" for row in rows)
    assert all(row["source"] == "demo" for row in rows)
    assert [row["seq"] for row in rows] == [1, 2]
    assert [row["hash"] for row in rows] == [first["hash"], second["hash"]]
    assert rows[1]["prev_hash"] == first["hash"]


def test_broken_chain_produces_no_export(paths: Paths) -> None:
    audit = AuditLog(paths.logs_dir / "audit.jsonl")
    audit.append("one")
    audit.append("two")
    path = paths.logs_dir / "audit.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    entries[0]["data"] = {"edited": True}
    path.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n")
    with pytest.raises(HAIBOXError, match="audit chain is invalid"):
        export_chain(audit)


def test_corrupt_line_is_reported(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    audit.append("one")
    path = paths.data_dir / "audit.jsonl"
    path.write_text(path.read_text() + "not json\n")
    with pytest.raises(HAIBOXError, match="cannot read audit chain"):
        export_chain(audit)


def test_legacy_secret_is_redacted(paths: Paths) -> None:
    # Simulate a row written before the flag-redaction fix: valid chain,
    # unredacted content. The export must still not leak it.
    from haibox.audit import GENESIS_HASH, _hash_payload

    paths.ensure()
    path = paths.data_dir / "audit.jsonl"
    row = {
        "actor": "tester",
        "data": {"command": "curl -u admin:hunter2 https://example.test"},
        "engagement": None,
        "event": "legacy",
        "seq": 1,
        "timestamp": "2026-01-01T00:00:00+00:00",
        "prev_hash": GENESIS_HASH,
    }
    row["hash"] = _hash_payload(row)
    path.write_text(json.dumps(row) + "\n")
    assert "hunter2" in path.read_text()
    exported = export_chain(AuditLog(path))
    assert "hunter2" not in exported
    assert "***REDACTED***" in exported


def test_command_rows_are_included_and_linked(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    commands = CommandLog(paths.data_dir / "commands.jsonl")
    audit.append("engagement.created", engagement="demo")
    entry = commands.append(
        engagement="demo",
        container="haibox-demo",
        argv=["curl", "-u", "admin:hunter2", "https://example.test"],
        action_class="enumerate",
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
            "container": "haibox-demo",
            "command": list(entry.argv),
            "action_class": entry.action_class,
            "scope_decision": entry.scope_decision,
            "exit_code": entry.exit_code,
            "duration_ms": entry.duration_ms,
        },
    )
    rows = _rows(export_chain(audit, commands=commands, source="demo"))
    assert [(row["kind"], row["seq"]) for row in rows] == [
        ("audit", 1),
        ("audit", 2),
        ("command", 1),
    ]
    command = rows[2]
    assert command["engagement"] == "demo"
    assert command["action_class"] == "enumerate"
    assert "hunter2" not in json.dumps(command)
    assert "***REDACTED***" in json.dumps(command)


def test_broken_command_chain_produces_no_export(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    commands = CommandLog(paths.data_dir / "commands.jsonl")
    audit.append("engagement.created", engagement="demo")
    entry = commands.append(
        engagement="demo",
        container="haibox-demo",
        argv=["whoami"],
        action_class="read_only",
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
            "container": "haibox-demo",
            "command": list(entry.argv),
            "action_class": entry.action_class,
            "scope_decision": entry.scope_decision,
            "exit_code": entry.exit_code,
            "duration_ms": entry.duration_ms,
        },
    )
    path = paths.data_dir / "commands.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    entries[0]["argv"] = ["modified"]
    path.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n")
    with pytest.raises(HAIBOXError, match="command log is invalid"):
        export_chain(audit, commands=commands, source="demo")


def test_broken_audit_link_produces_no_export(paths: Paths) -> None:
    audit = AuditLog(paths.data_dir / "audit.jsonl")
    commands = CommandLog(paths.data_dir / "commands.jsonl")
    audit.append("engagement.created", engagement="demo")
    entry = commands.append(
        engagement="demo",
        container="haibox-demo",
        argv=["whoami"],
        action_class="read_only",
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
            "container": "haibox-demo",
            "command": list(entry.argv),
            "action_class": entry.action_class,
            "scope_decision": entry.scope_decision,
            "exit_code": entry.exit_code,
            "duration_ms": entry.duration_ms,
        },
    )
    path = paths.data_dir / "audit.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    assert entries[-1]["event"] == "command.executed"
    path.write_text(json.dumps(entries[0]) + "\n")
    with pytest.raises(HAIBOXError, match="command log is invalid"):
        export_chain(audit, commands=commands, source="demo")


def test_cli_export_streams_and_writes_private_file(
    cli_runner, prepared_paths: Paths, tmp_path: Path
) -> None:
    paths = prepared_paths
    audit = AuditLog(paths.logs_dir / "audit.jsonl")
    audit.append("engagement.created", engagement="demo", data={"profile": "core"})
    out = tmp_path / "audit.ndjson"
    result = invoke(cli_runner, paths, "audit", "export", "--output", str(out))
    assert result.exit_code == 0, result.output
    rows = _rows(result.stdout)
    assert len(rows) == 1
    assert rows[0]["event"] == "engagement.created"
    assert out.read_text() == result.stdout
    assert out.stat().st_mode & 0o777 == 0o600


def test_cli_export_refuses_symlink_output(
    cli_runner, prepared_paths: Paths, tmp_path: Path
) -> None:
    paths = prepared_paths
    target = tmp_path / "target.ndjson"
    target.write_text("keep me\n")
    link = tmp_path / "link.ndjson"
    link.symlink_to(target)
    result = invoke(cli_runner, paths, "audit", "export", "--output", str(link))
    assert result.exit_code != 0
    assert result.exception is not None
    assert "symbolic link" in str(result.exception)
    assert target.read_text() == "keep me\n"


def test_cli_export_engagement_includes_commands(cli_runner, prepared_paths: Paths) -> None:
    paths = prepared_paths
    result = invoke(
        cli_runner,
        paths,
        "engagement",
        "init",
        "demo",
        "--target",
        "10.0.0.5",
        "--authorized-by",
        "tester",
    )
    assert result.exit_code == 0, result.output
    result = invoke(cli_runner, paths, "audit", "export", "--engagement", "demo")
    assert result.exit_code == 0, result.output
    rows = _rows(result.stdout)
    assert any(row["kind"] == "audit" and row["source"] == "demo" for row in rows)
    assert all(row["source"] == "demo" for row in rows)


def test_cli_export_refuses_broken_chain(cli_runner, prepared_paths: Paths) -> None:
    paths = prepared_paths
    audit = AuditLog(paths.logs_dir / "audit.jsonl")
    audit.append("one")
    audit.append("two")
    path = paths.logs_dir / "audit.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    entries[0]["data"] = {"edited": True}
    path.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n")
    result = invoke(cli_runner, paths, "audit", "export")
    assert result.exit_code != 0
    assert result.exception is not None
    assert "invalid" in str(result.exception)
    assert result.stdout == ""
