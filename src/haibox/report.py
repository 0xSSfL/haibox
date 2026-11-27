"""Render host-side engagement reports from recorded data."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from haibox.audit import AuditLog, AuditVerification
from haibox.commandlog import CommandLog, CommandLogVerification
from haibox.engagement import EngagementManager
from haibox.errors import AuditError, ReportError
from haibox.evidence import EvidenceEntry, EvidenceStore
from haibox.findings import Finding, FindingStore, Severity
from haibox.models import Engagement, Scope
from haibox.paths import Paths
from haibox.scope import scope_to_json
from haibox.utils.time import iso_now, parse_timestamp
from haibox.vault import Vault

FORMATS = ("md", "pdf")
TIMELINE_LIMIT = 200
_SEVERITY_ORDER = {severity: rank for rank, severity in enumerate(reversed(Severity))}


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
    lines.append("Provenance:")
    lines.append("")
    lines.append(f"- Scope hash: `{_cell(engagement.scope_hash) or 'unbound'}`")
    lines.append(f"- Profile hash: `{_cell(engagement.profile_hash) or 'unhashed'}`")
    lines.append(f"- Authorised by: {_cell(scope.authorized_by) or 'not recorded'}")
    lines.append(
        f"- Authorisation reference: {_cell(scope.authorization_ref) or 'not recorded'}"
    )
    lines.append(f"- Not before: {scope.not_before or 'not set'}")
    lines.append(f"- Expires: {scope.expires or 'not set'}")
    lines.append("")
    if scope.notes:
        lines.extend(["Scope notes:", "", scope.notes.strip(), ""])
    return lines


def _evidence_section(
    store: EvidenceStore,
    entries: list[EvidenceEntry],
    command_ids: set[str],
) -> list[str]:
    verification = store.verify()
    lines = ["## Evidence", ""]
    if not entries:
        lines.extend(["_No evidence recorded._", ""])
        return lines
    lines.append(f"Manifest verification: **{'valid' if verification.valid else 'FAILED'}**")
    lines.append("")
    for error in verification.errors:
        lines.append(f"- `{_cell(error)}`")
    lines.append("")
    lines.append("| ID | Original name | Size | SHA-256 | Tags | Command | Note |")
    lines.append("|---|---|---|---|---|---|---|")
    for entry in entries:
        command = (
            f"`{_reference(entry.command_id, command_ids)}`" if entry.command_id else "-"
        )
        lines.append(
            f"| `{_cell(entry.id)}` | {_cell(entry.original_name)} | {entry.size} "
            f"| `{entry.sha256}` | {_cell(', '.join(entry.tags))} | {command} "
            f"| {_cell(entry.note)} |"
        )
    lines.append("")
    return lines


def _command_verdict(commands: CommandLogVerification) -> list[str]:
    verdict = "valid" if commands.valid else "INVALID"
    if not commands.entries and not commands.valid:
        verdict = "unreadable"
    lines = [f"Command log: **{verdict}** ({commands.entries} entries)", ""]
    if commands.error:
        lines.extend([f"`{_cell(commands.error)}`", ""])
    return lines


def _audit_section(
    verification: AuditVerification, commands: CommandLogVerification | None = None
) -> list[str]:
    if not verification.entries and verification.valid:
        # An empty audit log still has to report the command log: a command
        # entry with no audit back-link is exactly what that verdict says.
        lines = ["## Audit", "", "_No audit entries._", ""]
        if commands is not None and (commands.entries or not commands.valid):
            lines.extend(_command_verdict(commands))
        return lines
    if verification.valid:
        state = "valid"
    elif verification.error and not verification.entries:
        # An unreadable file has no entries to show: say so instead of claiming
        # that a chain with nothing in it is broken.
        state = "unreadable"
    else:
        state = "BROKEN"
    lines = [
        "## Audit",
        "",
        f"Entries: {verification.entries}",
        "",
        f"Hash chain: **{state}**",
        "",
    ]
    if verification.error:
        lines.extend([f"`{_cell(verification.error)}`", ""])
    lines.append(f"Chain head: `{verification.last_hash}`")
    lines.append("")
    if commands is not None:
        # Provenance is only as good as the command chain behind it, so the
        # report states its state in the same place as the audit verdict.
        lines.extend(_command_verdict(commands))
    return lines


def _literal(value: str) -> str:
    """Keep recorded text on one Markdown line without interpreting markup."""

    return re.sub(r"([\\\x60*_\[\]<>|&~])", r"\\\1", " ".join(value.splitlines()))


def _reference(value: str, known_ids: set[str]) -> str:
    text = _literal(value)
    return text if value in known_ids else f"{text} (unresolved)"


def _findings_section(
    findings: list[Finding], evidence_ids: set[str], command_ids: set[str]
) -> list[str]:
    lines = ["## Findings", ""]
    if not findings:
        return lines + ["_No findings recorded._", ""]

    lines.extend(
        ["| ID | Title | Severity | Status | Evidence | Command |", "|---|---|---|---|---|---|"]
    )
    for entry in findings:
        evidence = ", ".join(_reference(value, evidence_ids) for value in entry.evidence_ids)
        command = _reference(entry.command_id, command_ids) if entry.command_id else "-"
        lines.append(
            f"| {entry.id} | {_literal(entry.title)} | {entry.severity} "
            f"| {_literal(entry.status)} | {evidence or '-'} | {command} |"
        )
    lines.append("")
    for entry in findings:
        if entry.description.strip():
            lines.extend([f"- {entry.id} — {_literal(entry.description)}", ""])
    return lines


def _recommendations_section(findings: list[Finding]) -> list[str]:
    items = [
        f"- {entry.id} — {_literal(entry.recommendation)}"
        for entry in findings
        if entry.recommendation.strip()
    ]
    return ["## Recommendations", "", *(items or ["_No recommendations recorded._"]), ""]


def _command_detail(entry: dict[str, Any]) -> str:
    argv = entry.get("argv")
    command = json.dumps(argv) if isinstance(argv, list) else "argv unavailable"
    exit_code = entry.get("exit_code")
    exit_text = str(exit_code) if exit_code is not None else "unknown"
    return f"{entry.get('id', '')} — {command} (exit {exit_text})"


def _audit_detail(entry: dict[str, Any]) -> str:
    detail = f"{entry.get('event', '')} (audit #{entry.get('seq', '?')})"
    data = entry.get("data")
    if isinstance(data, dict):
        record_id = data.get("id") or data.get("command_id")
        if isinstance(record_id, str):
            detail += f" — {record_id}"
    return detail


def _timeline_section(
    evidence: list[EvidenceEntry],
    commands: list[dict[str, Any]],
    findings: list[Finding],
    audit: list[dict[str, Any]],
) -> list[str]:
    events: list[tuple[object, str, str]] = [
        (entry.added_at, "Evidence added", f"{entry.id} — {entry.original_name}")
        for entry in evidence
    ]
    events.extend(
        (entry.get("timestamp"), "Command", _command_detail(entry)) for entry in commands
    )
    events.extend(
        (entry.created_at.isoformat(), "Finding created", f"{entry.id} — {entry.title}")
        for entry in findings
    )
    events.extend((entry.get("timestamp"), "Audit", _audit_detail(entry)) for entry in audit)
    rows: list[tuple[datetime, str, str, str]] = []
    for timestamp, source, detail in events:
        if isinstance(timestamp, str):
            try:
                when = parse_timestamp(timestamp)
            except ValueError:
                continue
            rows.append((when, timestamp, source, detail))
    rows.sort(key=lambda row: row[0])

    lines = [
        "## Timeline", "", f"Up to {TIMELINE_LIMIT} most recent events, in chronological order.", ""
    ]
    if skipped := len(events) - len(rows):
        lines.extend([f"Events with missing or invalid timestamps: {skipped}.", ""])
    if not rows:
        return lines + ["_No activity recorded._", ""]

    lines.extend(["| Timestamp | Source | Event |", "|---|---|---|"])
    for _, timestamp, source, detail in rows[-TIMELINE_LIMIT:]:
        lines.append(f"| {timestamp} | {source} | {_literal(detail)} |")
    return lines + [""]


def render_markdown(paths: Paths, engagement_id: str) -> str:
    """Render a deterministic report for one engagement."""

    engagement = EngagementManager(paths).load(engagement_id)
    runtime = engagement.runtime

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
        "",
    ]
    if engagement.notes:
        lines.extend(["## Notes", "", engagement.notes.strip(), ""])
    lines.extend(_scope_section(engagement, paths))

    evidence_store = EvidenceStore(paths.evidence_dir(engagement_id))
    evidence = evidence_store.list()
    # The vault ownership/mode check applies to a read as well as a write, so a
    # mis-provisioned vault fails this report closed instead of reading a chain
    # the platform would refuse to append to.
    audit = AuditLog(
        paths.engagement_audit_file(engagement_id),
        vault=Vault(paths),
        chain=engagement_id,
    )
    command_log = CommandLog(paths.commands_file(engagement_id))
    try:
        commands = command_log.read()
        command_verification = command_log.verify(audit)
    except AuditError as exc:
        # A report is most useful exactly when a log is unreadable; record the
        # failure and render the rest instead of raising.
        commands = []
        command_verification = CommandLogVerification(
            valid=False, entries=0, last_hash="", error=str(exc)
        )
    try:
        # One read for the verdict and the timeline: verifying a second read
        # would let a change between them supply unverified rows.
        audit_entries = audit.read()
        audit_verification = audit.verify(audit_entries)
    except AuditError as exc:
        # Same rule as the command log: the report says the chain could not be
        # read instead of failing, and no timeline row claims its authority.
        audit_entries = []
        audit_verification = AuditVerification(
            valid=False, entries=0, last_hash="", error=str(exc)
        )
    findings = sorted(
        FindingStore(paths.findings_file(engagement_id).parent).list(),
        key=lambda entry: (_SEVERITY_ORDER[entry.severity], entry.id),
    )
    # Only a verified chain may authorise a reference or a timeline row: rows
    # from an invalid chain are still shown in the audit section, not as proof.
    if command_verification.valid:
        command_ids = {
            entry["id"] for entry in commands if isinstance(entry.get("id"), str)
        }
        timeline_commands = commands
    else:
        command_ids = set()
        timeline_commands = []
    lines.extend(_evidence_section(evidence_store, evidence, command_ids))
    lines.extend(_audit_section(audit_verification, command_verification))
    lines.extend(
        _findings_section(
            findings,
            {entry.id for entry in evidence},
            command_ids,
        )
    )
    # A readable but hash-invalid chain does not authorise timeline rows either.
    lines.extend(
        _timeline_section(
            evidence,
            timeline_commands,
            findings,
            audit_entries if audit_verification.valid else [],
        )
    )
    lines.extend(_recommendations_section(findings))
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

