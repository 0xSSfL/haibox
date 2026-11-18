"""Engagement report regressions.

A report must only state recorded facts: a missing evidence manifest, an
unreadable scope file, or a broken audit chain has to be visible in the output
instead of looking like a clean result.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.errors import ReportError
from haibox.evidence import EvidenceStore
from haibox.findings import FindingStore
from haibox.report import TIMELINE_LIMIT, build_report, render_markdown
from tests.conftest import invoke


def _evidence(prepared_paths, tmp_path: Path) -> None:
    source = tmp_path / "capture.txt"
    source.write_text("captured\n", encoding="utf-8")
    EvidenceStore(prepared_paths.evidence_dir("demo")).add(source, note="web scan", tags=["web"])


def test_report_contains_scope_and_profile(prepared_paths, engagement) -> None:
    text = render_markdown(prepared_paths, "demo")

    assert "# Demo engagement" in text
    assert "| allowed | `10.10.20.5` |" in text
    assert "Allowed ports: 443" in text
    assert "`web-security`" in text


def test_report_flags_an_empty_evidence_store(prepared_paths, engagement) -> None:
    text = render_markdown(prepared_paths, "demo")

    assert "_No evidence recorded._" in text
    assert "## Findings\n\n_No findings recorded._" in text


def test_report_lists_evidence_with_hashes_and_verification(
    prepared_paths, engagement, tmp_path: Path
) -> None:
    _evidence(prepared_paths, tmp_path)

    text = render_markdown(prepared_paths, "demo")

    assert "Manifest verification: **valid**" in text
    assert "_No findings recorded._" in text
    assert "TODO" not in text
    assert "web scan" in text
    assert "web" in text


def test_report_flags_a_scope_file_that_drifted(prepared_paths, engagement) -> None:
    prepared_paths.scope_file("demo").write_text('{"allowed": ["10.9.9.9"]}\n', encoding="utf-8")

    text = render_markdown(prepared_paths, "demo")

    assert "differs from the frozen engagement snapshot" in text


def test_report_flags_a_broken_audit_chain(prepared_paths, engagement) -> None:
    log = prepared_paths.engagement_audit_file("demo")
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    entries[0]["event"] = "engagement.edited"
    log.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")

    text = render_markdown(prepared_paths, "demo")

    assert "Hash chain: **BROKEN**" in text


def test_report_states_the_command_log_verdict(prepared_paths, engagement) -> None:
    from haibox.commandlog import CommandLog

    log = CommandLog(prepared_paths.commands_file("demo"))
    audit = AuditLog(prepared_paths.engagement_audit_file("demo"))
    entry = log.append(
        engagement="demo",
        container="haibox-demo",
        argv=["whoami"],
        action_class="enumerate",
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
        },
    )
    assert "Command log: **valid** (1 entries)" in render_markdown(prepared_paths, "demo")

    # A command row with no back-link must be visible, not silently used as
    # provenance by the evidence and timeline sections.
    log.append(
        engagement="demo", container="haibox-demo", argv=["id"], action_class="enumerate"
    )
    text = render_markdown(prepared_paths, "demo")
    assert "Command log: **INVALID**" in text
    assert "referenced 0 time" in text


def test_evidence_names_the_command_that_produced_it(
    prepared_paths, engagement, tmp_path: Path
) -> None:
    from haibox.commandlog import CommandLog

    log = CommandLog(prepared_paths.commands_file("demo"))
    audit = AuditLog(prepared_paths.engagement_audit_file("demo"))
    entry = log.append(
        engagement="demo", container="haibox-demo", argv=["curl"], action_class="enumerate"
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
        },
    )
    source = tmp_path / "capture.txt"
    source.write_text("captured\n", encoding="utf-8")
    stored = EvidenceStore(prepared_paths.evidence_dir("demo")).add(
        source, note="web scan", command_id=entry.id
    )

    text = render_markdown(prepared_paths, "demo")

    assert "| ID | Original name | Size | SHA-256 | Tags | Command | Note |" in text
    row = next(line for line in text.splitlines() if stored.id in line)
    assert entry.id in row


def test_an_unreadable_command_log_becomes_a_verdict_not_a_crash(
    prepared_paths, engagement
) -> None:
    prepared_paths.commands_file("demo").write_text('{"seq": 1, "oops\n', encoding="utf-8")

    text = render_markdown(prepared_paths, "demo")

    assert "Command log: **unreadable**" in text
    assert "corrupt" in text


def test_build_writes_a_private_markdown_file(prepared_paths, engagement) -> None:
    result = build_report(prepared_paths, "demo")

    assert result.format == "md"
    assert result.path.is_file()
    assert result.path.stat().st_mode & 0o777 == 0o600
    assert result.path.parent == prepared_paths.reports_dir("demo")


def test_pdf_without_pandoc_fails_and_leaves_no_markdown(
    prepared_paths, engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("haibox.report.shutil.which", lambda _name: None)

    with pytest.raises(ReportError, match="pandoc"):
        build_report(prepared_paths, "demo", output_format="pdf")

    assert list(prepared_paths.reports_dir("demo").iterdir()) == []


def test_unsupported_format_is_rejected(prepared_paths, engagement) -> None:
    with pytest.raises(ReportError, match="unsupported report format"):
        build_report(prepared_paths, "demo", output_format="docx")


def test_report_build_cli_audits(prepared_paths, engagement, cli_runner) -> None:
    result = invoke(cli_runner, prepared_paths, "report", "build", "demo")

    assert result.exit_code == 0, result.output
    events = [
        json.loads(line)["event"]
        for line in prepared_paths.engagement_audit_file("demo").read_text().splitlines()
    ]
    assert "report.generated" in events


def test_report_list_shows_generated_files(prepared_paths, engagement, cli_runner) -> None:
    build_report(prepared_paths, "demo")

    result = invoke(cli_runner, prepared_paths, "report", "list", "demo")

    assert result.exit_code == 0, result.output
    assert "-report.md" in result.output


def test_findings_are_sorted_with_descriptions_and_recommendations(
    prepared_paths, engagement
) -> None:
    store = FindingStore(prepared_paths.findings_file("demo").parent)
    low = store.add("Low | title", severity="low")
    high = store.add("High", severity="high", status="fixed")
    critical = store.add(
        "Critical",
        severity="critical",
        description="Recorded detail.",
        recommendation="Apply the critical fix.",
    )
    second_high = store.add("Second high", severity="high")

    text = render_markdown(prepared_paths, "demo")
    findings = text.split("## Findings\n", 1)[1].split("## Timeline\n", 1)[0]
    rows = [line for line in findings.splitlines() if line.startswith("| finding-")]
    assert [line.split("|")[1].strip() for line in rows] == [
        critical.id,
        high.id,
        second_high.id,
        low.id,
    ]
    assert "| ID | Title | Severity | Status | Evidence | Command |" in findings
    assert "| High | high | fixed | - | - |" in findings
    assert r"Low \| title" in findings
    assert f"{critical.id} — Recorded detail." in findings
    assert f"## Recommendations\n\n- {critical.id} — Apply the critical fix." in text


def test_report_marks_removed_references_as_unresolved(
    prepared_paths, engagement, tmp_path
) -> None:
    command = CommandLog(prepared_paths.commands_file("demo")).append(
        engagement="demo",
        container="haibox-demo",
        action_class="command",
        argv=["true"],
    )
    source = tmp_path / "capture.txt"
    source.write_text("captured", encoding="utf-8")
    evidence = EvidenceStore(prepared_paths.evidence_dir("demo"))
    captured = evidence.add(source, command_id=command.id)
    retained = evidence.add(source, command_id=command.id)
    finding = FindingStore(prepared_paths.findings_file("demo").parent).add(
        "Observation",
        severity="high",
        command_id=command.id,
        evidence_ids=[captured.id, retained.id],
    )

    evidence.remove(captured.id)
    prepared_paths.commands_file("demo").unlink()
    text = render_markdown(prepared_paths, "demo")
    assert (
        f"| {finding.id} | Observation | high | open | {captured.id} (unresolved), "
        f"{retained.id} | {command.id} (unresolved) |"
    ) in text


def test_timeline_uses_recorded_times_and_preserves_argv(
    prepared_paths, engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command_time = "2026-01-01T03:00:00+02:00"
    evidence_time = "2026-01-01T02:00:00+00:00"
    audit_time = "2026-01-01T04:00:00+00:00"
    finding_time = datetime(2026, 1, 1, 3, tzinfo=UTC)
    monkeypatch.setattr("haibox.commandlog.iso_now", lambda: command_time)
    monkeypatch.setattr("haibox.evidence.iso_now", lambda: evidence_time)
    monkeypatch.setattr("haibox.findings.utc_now", lambda: finding_time)
    monkeypatch.setattr("haibox.audit.iso_now", lambda: audit_time)

    command = CommandLog(prepared_paths.commands_file("demo")).append(
        engagement="demo",
        container="haibox-demo",
        action_class="command",
        argv=["cat", "file  name.txt"],
        exit_code=2,
    )
    source = tmp_path / "capture.txt"
    source.write_text("capture", encoding="utf-8")
    evidence = EvidenceStore(prepared_paths.evidence_dir("demo")).add(source)
    finding = FindingStore(prepared_paths.findings_file("demo").parent).add(
        "Observation",
        severity="info",
        evidence_ids=[evidence.id],
        command_id=command.id,
    )
    log = AuditLog(prepared_paths.engagement_audit_file("demo"))
    # Provenance has to be backed by a verified back-link, or the report must not
    # present the command as evidence.
    command_audit = log.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": command.id,
            "command_seq": command.seq,
            "command_hash": command.hash,
        },
    )
    command_audit_seq = command_audit["seq"]
    audit = log.append(
        "finding.added",
        engagement="demo",
        data={"id": finding.id},
    )

    text = render_markdown(prepared_paths, "demo")
    assert text == render_markdown(prepared_paths, "demo")
    assert f"| {evidence.id} | {command.id} |" in text
    timeline = text.split("## Timeline\n", 1)[1]
    expected = [
        f"| {command_time} | Command | {command.id} — "
        r'\["cat", "file  name.txt"\] (exit 2) |',
        f"| {evidence_time} | Evidence added | {evidence.id} — capture.txt |",
        f"| {finding_time.isoformat()} | Finding created | {finding.id} — Observation |",
        f"| {audit_time} | Audit | command.executed (audit #{command_audit_seq}) — {command.id} |",
        f"| {audit_time} | Audit | finding.added (audit #{audit['seq']}) — {finding.id} |",
    ]
    positions = [timeline.index(row) for row in expected]
    assert positions == sorted(positions)


def test_timeline_caps_rows_to_most_recent(
    prepared_paths, engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = AuditLog(prepared_paths.engagement_audit_file("demo"))
    log.path.unlink()
    monkeypatch.setattr("haibox.audit.iso_now", lambda: "2026-01-01T00:00:00+00:00")
    for number in range(TIMELINE_LIMIT + 2):
        log.append(f"test.event-{number}", engagement="demo")

    text = render_markdown(prepared_paths, "demo")
    assert f"Up to {TIMELINE_LIMIT} most recent events" in text
    rows = [line for line in text.splitlines() if "| Audit | test.event-" in line]
    assert len(rows) == TIMELINE_LIMIT
    assert "test.event-2 (audit #3)" in rows[0]
    assert f"test.event-{TIMELINE_LIMIT + 1} (audit #{TIMELINE_LIMIT + 2})" in rows[-1]


def test_timeline_without_recorded_activity(prepared_paths, engagement) -> None:
    prepared_paths.engagement_audit_file("demo").unlink()

    text = render_markdown(prepared_paths, "demo")
    assert "_No activity recorded._" in text
    assert "| Timestamp | Source | Event |" not in text


def test_report_states_an_unreadable_audit_log(prepared_paths, engagement) -> None:
    """A report is most useful exactly when a log cannot be read."""

    prepared_paths.engagement_audit_file("demo").write_bytes(b"\xff\xfe broken\n")

    text = render_markdown(prepared_paths, "demo")

    assert "Hash chain: **unreadable**" in text
    assert "Command log:" in text
