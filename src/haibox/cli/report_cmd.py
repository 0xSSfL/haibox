"""Report scaffolding commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli import ui
from haibox.cli.context import get_context
from haibox.engagement import EngagementManager
from haibox.report import FORMATS, build_report

report_app = typer.Typer(help="Generate and list engagement reports.")
console = Console()


def _engagement_id(obj, value: str | None) -> str:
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
    """Write a report scaffold from the snapshot, evidence, and audit chain."""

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


__all__ = ["report_app"]
