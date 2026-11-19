"""Engagement report scaffolding.

The report is a Markdown document built from the frozen engagement snapshot,
the evidence manifest, and the audit chain.  It is host-side data: it is written
under ``reports/`` and never mounted into a runner.

Only recorded facts are emitted.  Findings, timeline, and recommendations are
explicit empty sections, so a reader can always tell an unimplemented section
from a missing one.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from haibox.audit import AuditLog
from haibox.engagement import EngagementManager
from haibox.errors import ReportError
from haibox.evidence import EvidenceStore
from haibox.models import Engagement, Scope
from haibox.paths import Paths
from haibox.scope import scope_to_json
from haibox.utils.time import iso_now

FORMATS = ("md", "pdf")


@dataclass(frozen=True)
class ReportResult:
    path: Path
    format: str
    bytes: int


def _cell(value: str) -> str:
    """Make a value safe inside a Markdown table cell."""

    return " ".join(value.split()).replace("|", "\\|") or "-"


def _scope_section(engagement: Engagement, paths: Paths) -> list[str]:
    scope: Scope = engagement.scope
    lines = ["## Scope", ""]
    expected = scope_to_json(scope).strip()
    try:
        actual = paths.scope_file(engagement.id).read_text(encoding="utf-8").strip()
    except OSError as exc:
        lines.append(f"> **Warning:** scope file unreadable: {exc}")
        lines.append("")
        actual = ""
    if actual and actual != expected:
        lines.append(
            "> **Warning:** the mounted `scope.json` differs from the frozen "
            "engagement snapshot. Run `haibox scope edit` to re-freeze it."
        )
        lines.append("")
    lines.append("| Kind | Entry |")
    lines.append("|---|---|")
    for entry in scope.allowed:
        lines.append(f"| allowed | `{_cell(entry)}` |")
    for entry in scope.excluded:
        lines.append(f"| excluded | `{_cell(entry)}` |")
    if not scope.allowed and not scope.excluded:
        lines.append("| allowed | none (everything is denied) |")
    lines.append("")
    ports = ", ".join(str(port) for port in scope.allowed_ports)
    lines.append(f"Allowed ports: {ports or 'any'}")
    lines.append("")
    if scope.notes:
        lines.extend(["Scope notes:", "", scope.notes.strip(), ""])
    return lines


def _evidence_section(paths: Paths, engagement_id: str) -> tuple[list[str], int]:
    store = EvidenceStore(paths.evidence_dir(engagement_id))
    verification = store.verify()
    lines = ["## Evidence", ""]
    if not verification.entries:
        lines.extend(["_No evidence recorded._", ""])
        return lines, 0
    lines.append(f"Manifest verification: **{'valid' if verification.valid else 'FAILED'}**")
    lines.append("")
    for error in verification.errors:
        lines.append(f"- `{_cell(error)}`")
    lines.append("")
    lines.append("| ID | Original name | Size | SHA-256 | Tags | Note |")
    lines.append("|---|---|---|---|---|---|")
    for entry in store.list():
        lines.append(
            f"| `{_cell(entry.id)}` | {_cell(entry.original_name)} | {entry.size} "
            f"| `{entry.sha256}` | {_cell(', '.join(entry.tags))} | {_cell(entry.note)} |"
        )
    lines.append("")
    return lines, verification.entries


def _audit_section(paths: Paths, engagement_id: str) -> list[str]:
    from haibox.vault import Vault  # local import: avoids a module cycle

    log = AuditLog(
        paths.engagement_audit_file(engagement_id),
        vault=Vault(paths),
        chain=engagement_id,
    )
    entries = log.read()
    if not entries:
        return ["## Audit", "", "_No audit entries._", ""]
    verification = log.verify()
    lines = [
        "## Audit",
        "",
        f"Entries: {verification.entries}",
        "",
        f"Hash chain: **{'valid' if verification.valid else 'BROKEN'}**",
        "",
    ]
    if verification.error:
        lines.extend([f"`{_cell(verification.error)}`", ""])
    lines.append(f"Chain head: `{verification.last_hash}`")
    lines.append("")
    return lines


def render_markdown(paths: Paths, engagement_id: str) -> str:
    """Render the report scaffold for one engagement."""

    engagement = EngagementManager(paths).load(engagement_id)
    runtime = engagement.runtime
    generated = iso_now()

    lines = [
        f"# {engagement.name}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Engagement | `{_cell(engagement.id)}` |",
        f"| Owner | {_cell(engagement.owner)} |",
        f"| Status | {_cell(engagement.status)} |",
        f"| Profile | `{_cell(engagement.profile)}` |",
        f"| Image | `{_cell(engagement.image)}` |",
        f"| Network | `{_cell(runtime.network_mode)}` |",
        f"| Resources | {runtime.cpus} cpu, {_cell(runtime.memory)}, {runtime.pids_limit} pids |",
        f"| Created | {_cell(engagement.created_at.isoformat())} |",
        f"| Generated | {generated} |",
        "",
    ]
    if engagement.notes:
        lines.extend(["## Notes", "", engagement.notes.strip(), ""])
    lines.extend(_scope_section(engagement, paths))

    evidence_lines, evidence_count = _evidence_section(paths, engagement_id)
    lines.extend(evidence_lines)
    lines.extend(_audit_section(paths, engagement_id))

    unverified = (
        "| `TODO` | Placeholder: not derived from evidence yet. |" if evidence_count else ""
    )
    lines.extend(
        [
            "## Findings",
            "",
            "| ID | Title | Severity | Evidence |",
            "|---|---|---|---|",
            unverified,
            "",
            "## Timeline",
            "",
            "_Not recorded yet._",
            "",
            "## Recommendations",
            "",
            "_Not written yet._",
            "",
        ]
    )
    return "\n".join(lines)


def build_report(
    paths: Paths,
    engagement_id: str,
    *,
    output_format: str = "md",
    destination: Path | None = None,
) -> ReportResult:
    """Write a report file and return where it landed."""

    if output_format not in FORMATS:
        raise ReportError(f"unsupported report format {output_format!r}")
    text = render_markdown(paths, engagement_id)
    reports = paths.reports_dir(engagement_id)
    reports.mkdir(parents=True, exist_ok=True, mode=0o700)

    stamp = iso_now().replace(":", "").split(".")[0]
    markdown_path = destination or reports / f"{stamp}-report.md"
    markdown_path = markdown_path.expanduser()
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        markdown_path.write_text(text, encoding="utf-8")
        markdown_path.chmod(0o600)
    except OSError as exc:
        raise ReportError(f"cannot write report {markdown_path}: {exc}") from exc

    if output_format == "md":
        return ReportResult(
            path=markdown_path, format="md", bytes=len(text.encode("utf-8"))
        )

    pandoc = shutil.which("pandoc")
    if pandoc is None:
        markdown_path.unlink(missing_ok=True)
        raise ReportError(
            "PDF synthesis needs pandoc on PATH; the Markdown report was removed, "
            "run again with --format md"
        )
    pdf_path = markdown_path.with_suffix(".pdf")
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [pandoc, str(markdown_path), "-o", str(pdf_path)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        markdown_path.unlink(missing_ok=True)
        raise ReportError(f"pandoc failed: {exc}") from exc
    if result.returncode != 0 or not pdf_path.is_file():
        detail = (result.stderr or result.stdout).strip().splitlines()
        markdown_path.unlink(missing_ok=True)
        reason = detail[-1] if detail else f"exit {result.returncode}"
        raise ReportError(f"pandoc could not produce a PDF: {reason}")
    pdf_path.chmod(0o600)
    return ReportResult(path=pdf_path, format="pdf", bytes=pdf_path.stat().st_size)

