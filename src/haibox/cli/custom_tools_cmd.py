"""CLI for host-provided custom tools exposed to every engagement runner."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli.context import get_context
from haibox.custom_tools import (
    add_tool,
    custom_tools_available,
    ensure_custom_tools_readable,
    initialize,
    list_tools,
    remove_tool,
    verify_structure,
)
from haibox.errors import ConfigError

custom_tools_app = typer.Typer(help="Manage custom tools available to all runners.")
console = Console()


@custom_tools_app.command("init")
def custom_tools_init(ctx: typer.Context) -> None:
    """Create the host-only custom-tools layout."""

    obj = get_context(ctx)
    root = initialize(obj.paths)
    obj.audit("custom-tools.initialized", data={"path": str(root)})
    console.print(f"Custom tools directory ready at [bold]{escape(str(root))}[/bold].")
    console.print(
        "HAIBOX does not execute custom tools on the host. Place self-contained "
        "executables in bin/ or use 'haibox custom-tools add'."
    )


@custom_tools_app.command("add")
def custom_tools_add(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Tool name used on PATH inside runners."),
    source: Path = typer.Argument(..., help="Host file to copy into the tool directory."),
    description: str = typer.Option("", "--description", help="Optional tool description."),
    force: bool = typer.Option(False, "--force", help="Replace an existing tool."),
) -> None:
    """Copy a host file into the read-only custom-tools directory."""

    obj = get_context(ctx)
    tool = add_tool(obj.paths, name, source, description=description, force=force)
    obj.audit("custom-tools.tool.added", data={"name": tool.name, "file": tool.file})
    console.print(f"Added custom tool [bold]{escape(tool.name)}[/bold] at {tool.file}.")


@custom_tools_app.command("list")
def custom_tools_list(ctx: typer.Context) -> None:
    """List registered custom tools."""

    obj = get_context(ctx)
    try:
        tools = list_tools(obj.paths)
    except ConfigError as exc:
        raise ConfigError(f"{exc}; run 'haibox custom-tools init' first") from exc
    if obj.json_output:
        typer.echo(json.dumps([tool.model_dump(mode="json") for tool in tools], indent=2))
        return
    if not tools:
        console.print("No custom tools registered.")
        return
    table = Table(title="Custom tools")
    table.add_column("Name", no_wrap=True)
    table.add_column("File", no_wrap=True)
    table.add_column("Description")
    table.add_column("SHA-256", no_wrap=True)
    for tool in tools:
        table.add_row(
            escape(tool.name),
            escape(tool.file),
            escape(tool.description),
            tool.sha256[:12],
        )
    console.print(table, crop=False)


@custom_tools_app.command("remove")
def custom_tools_remove(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Tool name to remove."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
) -> None:
    """Remove a registered custom tool."""

    obj = get_context(ctx)
    if not yes:
        typer.confirm(f"Remove custom tool {name!r}?", abort=True)
    remove_tool(obj.paths, name)
    obj.audit("custom-tools.tool.removed", data={"name": name})
    console.print(f"Removed custom tool [bold]{escape(name)}[/bold].")


@custom_tools_app.command("path")
def custom_tools_path(ctx: typer.Context) -> None:
    """Print the host custom-tools directory."""

    obj = get_context(ctx)
    typer.echo(str(obj.paths.custom_tools_dir))


@custom_tools_app.command("verify")
def custom_tools_verify(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Structurally verify custom tools without executing them."""

    obj = get_context(ctx)
    if not custom_tools_available(obj.paths):
        problems = ["custom tools are not initialized"]
    else:
        problems = verify_structure(obj.paths)
    payload = {
        "path": str(obj.paths.custom_tools_dir),
        "ready": not problems,
        "problems": problems,
        "execution": "never",
    }
    if json_output or obj.json_output:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        console.print(yaml.safe_dump(payload, sort_keys=False))
    if problems:
        raise typer.Exit(code=1)


@custom_tools_app.command("check-reader")
def custom_tools_check_reader(
    ctx: typer.Context,
    uid: int = typer.Option(..., "--uid", help="Runner UID to check."),
    gid: int = typer.Option(..., "--gid", help="Runner GID to check."),
) -> None:
    """Check that a runner identity can read the mounted directory."""

    obj = get_context(ctx)
    if not custom_tools_available(obj.paths):
        raise ConfigError("custom tools are not initialized or invalid")
    ensure_custom_tools_readable(obj.paths.custom_tools_dir, uid, gid)
    console.print(f"Custom tools are readable by {uid}:{gid}.")
