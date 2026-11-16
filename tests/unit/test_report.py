"""Report scaffold regressions.

A report must only state recorded facts: a missing evidence manifest, an
unreadable scope file, or a broken audit chain has to be visible in the output
instead of looking like a clean result.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haibox.errors import ReportError
from haibox.evidence import EvidenceStore
from haibox.report import build_report, render_markdown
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
    assert "## Findings" in text


def test_report_lists_evidence_with_hashes_and_verification(
    prepared_paths, engagement, tmp_path: Path
) -> None:
    _evidence(prepared_paths, tmp_path)

    text = render_markdown(prepared_paths, "demo")

    assert "Manifest verification: **valid**" in text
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
