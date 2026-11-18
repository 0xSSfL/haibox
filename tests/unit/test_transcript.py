"""Opt-in transcript capture, redaction, and evidence linking (B1)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.evidence import EvidenceStore
from haibox.paths import Paths
from haibox.transcript import (
    capture,
    container_path,
    redact_file,
    wrap_argv,
    wrap_interactive,
)
from haibox.utils.redact import REDACTED
from tests.conftest import invoke
from tests.fakes import FakeRuntime

FIXED_NAME = "session-test.log"


@pytest.fixture
def fixed_transcript_name(monkeypatch: pytest.MonkeyPatch) -> str:
    """Pin the generated name so a test can pre-create the file the runner writes."""

    monkeypatch.setattr(
        "haibox.cli.execution_cmd.transcript_name",
        lambda prefix="session": FIXED_NAME,
    )
    return FIXED_NAME


def _seed_transcript(paths: Paths, text: str, engagement_id: str = "demo") -> Path:
    log_dir = paths.workspace_dir(engagement_id) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = log_dir / FIXED_NAME
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_wrap_argv_quotes_the_command() -> None:
    wrapped = wrap_argv(["nmap", "-sV", "10.10.20.5"], container_path("x.log"))

    assert wrapped[:4] == ["script", "-q", "-e", "-c"]
    assert wrapped[4] == "nmap -sV 10.10.20.5"
    assert wrapped[5] == "/workspace/logs/x.log"


def test_wrap_argv_quotes_embedded_spaces() -> None:
    wrapped = wrap_argv(["sh", "-c", "echo hello world"], container_path("x.log"))
    assert wrapped[4] == "sh -c 'echo hello world'"


def test_wrap_interactive_keeps_the_shell() -> None:
    assert wrap_interactive(container_path("x.log")) == [
        "script",
        "-q",
        "-e",
        "/workspace/logs/x.log",
        "/bin/bash",
    ]


def test_redact_file_scrubs_and_reports(tmp_path: Path) -> None:
    path = tmp_path / "session.log"
    path.write_text(
        "nmap --password hunter2 10.10.20.5\ntoken=abc123\n", encoding="utf-8"
    )

    size, redactions = redact_file(path)

    text = path.read_text(encoding="utf-8")
    assert "hunter2" not in text
    assert "abc123" not in text
    assert REDACTED in text
    assert redactions >= 1
    assert size == len(text.encode("utf-8"))
    assert path.stat().st_mode & 0o777 == 0o600

    # Idempotent: a second pass must not count the existing markers again.
    assert redact_file(path)[1] == 0


def test_capture_stores_a_redacted_transcript_and_links_the_command(
    tmp_path: Path,
) -> None:
    log_dir = tmp_path / "workspace" / "logs"
    log_dir.mkdir(parents=True)
    source = log_dir / "session.log"
    source.write_text("curl --token s3cr3t\n", encoding="utf-8")
    store = EvidenceStore(tmp_path / "evidence")

    result = capture(store, source, command_id="cmd-000002-deadbeef")

    assert result.error is None
    assert result.evidence is not None
    assert result.evidence.command_id == "cmd-000002-deadbeef"
    assert result.evidence.tags == ["transcript"]
    assert result.redactions >= 1
    assert "s3cr3t" not in source.read_text(encoding="utf-8")
    assert store.verify().valid
    assert "s3cr3t" not in store.path_for(result.evidence).read_text(encoding="utf-8")


def test_capture_reports_a_missing_transcript(tmp_path: Path) -> None:
    result = capture(EvidenceStore(tmp_path / "evidence"), tmp_path / "missing.log")

    assert result.evidence is None
    assert "was not written" in (result.error or "")


def _events(paths: Paths) -> list[str]:
    return [
        entry["event"]
        for entry in AuditLog(paths.engagement_audit_file("demo")).read()
    ]


def test_run_with_transcript_records_evidence(
    cli_runner: CliRunner,
    paths: Paths,
    engagement,
    cli: FakeRuntime,
    fixed_transcript_name: str,
) -> None:
    _seed_transcript(paths, "nmap --password hunter2 10.10.20.5:443\n")

    result = invoke(
        cli_runner, paths, "run", "--transcript", "--", "nmap", "10.10.20.5:443"
    )

    assert result.exit_code == 0, result.output
    assert "transcript.captured" in _events(paths)
    store = EvidenceStore(paths.evidence_dir("demo"))
    entries = [entry for entry in store.list() if "transcript" in entry.tags]
    assert len(entries) == 1
    command = CommandLog(paths.commands_file("demo")).read()[-1]
    assert entries[0].command_id == command["id"]
    stored = store.path_for(entries[0]).read_text(encoding="utf-8")
    assert "hunter2" not in stored
    # The workspace copy is redacted too, so no raw secret survives the session.
    workspace_copy = paths.workspace_dir("demo") / "logs" / fixed_transcript_name
    assert "hunter2" not in workspace_copy.read_text(encoding="utf-8")


def test_run_without_transcript_records_no_evidence(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "run", "--", "nmap", "10.10.20.5:443")

    assert result.exit_code == 0, result.output
    assert EvidenceStore(paths.evidence_dir("demo")).list() == []
    wrapped = cli.called("exec_capture")[0][1]
    assert "script" not in wrapped


def test_missing_recorder_does_not_fail_the_command(
    cli_runner: CliRunner,
    paths: Paths,
    engagement,
    cli: FakeRuntime,
    fixed_transcript_name: str,
) -> None:
    # The fake never writes the file, which is what a missing `script` looks like.
    result = invoke(cli_runner, paths, "run", "--transcript", "--", "whoami")

    assert result.exit_code == 0, result.output
    assert "transcript.failed" in _events(paths)
    assert EvidenceStore(paths.evidence_dir("demo")).list() == []


def test_shell_with_transcript_records_evidence(
    cli_runner: CliRunner,
    paths: Paths,
    engagement,
    cli: FakeRuntime,
    fixed_transcript_name: str,
) -> None:
    _seed_transcript(paths, "$ whoami\nroot\n")

    result = invoke(cli_runner, paths, "shell", "--transcript")

    assert result.exit_code == 0, result.output
    assert "transcript.captured" in _events(paths)
    entries = EvidenceStore(paths.evidence_dir("demo")).list()
    assert [entry.tags for entry in entries] == [["transcript"]]
    wrapped = cli.called("exec_interactive")[0][1]
    assert wrapped[0] == "script"


def test_shell_without_transcript_does_not_wrap(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "shell")

    assert result.exit_code == 0, result.output
    assert cli.called("exec_interactive")[0][1] == ("/bin/bash",)
