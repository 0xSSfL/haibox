"""Report and finding commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli import ui
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import FindingsError
from haibox.evidence import EvidenceStore
from haibox.findings import FindingStatus, FindingStore, Severity
from haibox.report import FORMATS, build_report

report_app = typer.Typer(help="Generate and list engagement reports.")
finding_app = typer.Typer(help="Record and manage engagement findings.")
report_app.add_typer(finding_app, name="finding")
console = Console()


def _engagement_id(obj: AppContext, value: str | None) -> str:
    return EngagementManager(obj.paths).resolve(value).id


@report_app.command("build")
def report_build(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    output_format: str = typer.Option(
        "md", "--format", "-f", help="Output format: md or pdf (needs pandoc)."
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Output path."),
) -> None:
    """Write a report with recorded findings, evidence, and activity."""

    if output_format not in FORMATS:
        raise typer.BadParameter(f"expected one of {', '.join(FORMATS)}", param_hint="--format")
    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    result = build_report(
        obj.paths, resolved, output_format=output_format, destination=output
    )
    obj.audit(
        "report.generated",
        engagement=resolved,
        data={"path": str(result.path), "format": result.format, "bytes": result.bytes},
    )
    if obj.json_output:
        ui.console.print_json(
            json.dumps(
                {"path": str(result.path), "format": result.format, "bytes": result.bytes},
                sort_keys=True,
            )
        )
        return
    console.print(f"Report [bold]{escape(str(result.path))}[/bold] ({result.format})")


@report_app.command("list")
def report_list(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """List generated reports."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    reports = obj.paths.reports_dir(resolved)
    files = sorted(path for path in reports.glob("*") if path.is_file()) if reports.is_dir() else []
    if not files:
        console.print("No reports.")
        return
    table = Table(title=f"Reports for {resolved}", box=box.SIMPLE_HEAD)
    table.add_column("Report")
    table.add_column("Size")
    for path in files:
        table.add_row(escape(path.name), str(path.stat().st_size))
    console.print(table)


@finding_app.command("add")
def finding_add(
    ctx: typer.Context,
    title: str = typer.Argument(...),
    severity: Severity = typer.Option(..., "--severity"),
    description: str = typer.Option("", "--description"),
    evidence_ids: list[str] | None = typer.Option(None, "--evidence", help="Evidence ID to link."),
    command_id: str = typer.Option("", "--command-id"),
    recommendation: str = typer.Option("", "--recommendation"),
    status: FindingStatus = typer.Option(FindingStatus.OPEN, "--status"),
    engagement_id: str | None = typer.Option(None, "--engagement"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Record a finding with optional evidence and command references."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if evidence_ids:
        known_evidence = {
            entry.id for entry in EvidenceStore(obj.paths.evidence_dir(resolved)).list()
        }
        for evidence_id in evidence_ids:
            if evidence_id not in known_evidence:
                raise FindingsError(f"unknown evidence id: {evidence_id}")
    if command_id:
        commands = CommandLog(obj.paths.commands_file(resolved)).read()
        if not any(entry.get("id") == command_id for entry in commands):
            raise FindingsError(f"unknown command id: {command_id}")

    store = FindingStore(obj.paths.findings_file(resolved).parent)
    entry = store.add(
        title,
        severity=severity,
        description=description,
        status=status,
        evidence_ids=evidence_ids,
        command_id=command_id,
        recommendation=recommendation,
    )
    obj.audit(
        "finding.added",
        engagement=resolved,
        data={
            "id": entry.id,
            "severity": entry.severity,
            "status": entry.status,
            "evidence_ids": entry.evidence_ids,
            "command_id": entry.command_id,
        },
    )
    if json_output or obj.json_output:
        typer.echo(entry.model_dump_json())
    else:
        console.print(f"Finding [bold]{entry.id}[/bold]")


@finding_app.command("list")
def finding_list(
    ctx: typer.Context,
    severity: Severity | None = typer.Option(None, "--severity"),
    status: FindingStatus | None = typer.Option(None, "--status"),
    engagement_id: str | None = typer.Option(None, "--engagement"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List findings, optionally filtered by severity and status."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    entries = FindingStore(obj.paths.findings_file(resolved).parent).list(
        severity=severity, status=status
    )
    if json_output or obj.json_output:
        typer.echo(json.dumps([entry.model_dump(mode="json") for entry in entries]))
        return
    if not entries:
        console.print("No findings.")
        return
    table = Table(title=f"Findings for {resolved}", box=box.SIMPLE_HEAD)
    table.add_column("ID", no_wrap=True)
    table.add_column("Title")
    table.add_column("Severity")
    table.add_column("Status")
    for entry in entries:
        table.add_row(entry.id, escape(entry.title), entry.severity, entry.status)
    console.print(table)


@finding_app.command("status")
def finding_status(
    ctx: typer.Context,
    finding_id: str = typer.Argument(...),
    status: FindingStatus = typer.Argument(...),
    engagement_id: str | None = typer.Option(None, "--engagement"),
) -> None:
    """Set a finding's status."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    entry = FindingStore(obj.paths.findings_file(resolved).parent).update_status(finding_id, status)
    obj.audit(
        "finding.status_changed", engagement=resolved, data={"id": entry.id, "status": status}
    )
    console.print(f"Finding [bold]{entry.id}[/bold] is {entry.status}.")


@finding_app.command("rm")
def finding_remove(
    ctx: typer.Context,
    finding_id: str = typer.Argument(...),
    engagement_id: str | None = typer.Option(None, "--engagement"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Remove a finding."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if not (yes or obj.assume_yes):
        typer.confirm(f"Remove finding {finding_id!r}?", abort=True)
    FindingStore(obj.paths.findings_file(resolved).parent).remove(finding_id)
    obj.audit("finding.removed", engagement=resolved, data={"id": finding_id})
    console.print(f"Removed finding [bold]{finding_id}[/bold]")


__all__ = ["report_app"]
