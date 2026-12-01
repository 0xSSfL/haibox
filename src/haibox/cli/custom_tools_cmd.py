"""CLI for host-provided custom tools exposed to every engagement runner."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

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
    materialize_profile_tools,
    remove_tool,
    tools_for_profile,
    verify_structure,
)
from haibox.errors import ConfigError
from haibox.paths import Paths
from haibox.profiles import list_profiles

custom_tools_app = typer.Typer(
    help="Manage host tools exposed read-only to engagement runners."
)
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


def _validate_profiles(paths: Paths, names: Sequence[str]) -> list[str]:
    """Reject profile names that do not exist in the profile catalog.

    A typo would otherwise register a tool that no runner ever mounts: the tool
    would look installed and be silently absent from every container.
    """

    if not names:
        return []
    known = set(list_profiles(paths))
    unknown = sorted({name for name in names if name not in known})
    if unknown:
        raise ConfigError(
            f"unknown profile(s): {', '.join(unknown)}; "
            f"known profiles: {', '.join(sorted(known))}"
        )
    return sorted(set(names))


@custom_tools_app.command("add")
def custom_tools_add(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Tool name used on PATH inside runners."),
    source: Path = typer.Argument(..., help="Host file to copy into the tool directory."),
    description: str = typer.Option("", "--description", help="Optional tool description."),
    profile: list[str] = typer.Option(
        [],
        "--profile",
        help=(
            "Restrict this tool to a profile (repeatable), e.g. --profile web-security. "
            "Omit to expose it to every profile."
        ),
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Replace an existing tool, including changing which profiles it is scoped to.",
    ),
) -> None:
    """Copy a host file into the read-only custom-tools directory."""

    obj = get_context(ctx)
    profiles = _validate_profiles(obj.paths, profile)
    tool = add_tool(
        obj.paths,
        name,
        source,
        description=description,
        profiles=profiles,
        force=force,
    )
    obj.audit(
        "custom-tools.tool.added",
        data={"name": tool.name, "file": tool.file, "profiles": list(tool.profiles)},
    )
    scope = "every profile" if not tool.profiles else ", ".join(tool.profiles)
    console.print(
        f"Added custom tool [bold]{escape(tool.name)}[/bold] at {tool.file} "
        f"(available to: {escape(scope)})."
    )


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
    table.add_column("Profiles")
    table.add_column("Description")
    table.add_column("SHA-256", no_wrap=True)
    for tool in tools:
        table.add_row(
            escape(tool.name),
            escape(tool.file),
            escape(", ".join(tool.profiles) or "all"),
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
    profile: str | None = typer.Option(
        None,
        "--profile",
        help="Also verify what a profile's runner would mount.",
    ),
) -> None:
    """Structurally verify custom tools without executing them."""

    obj = get_context(ctx)
    if not custom_tools_available(obj.paths):
        problems = ["custom tools are not initialized"]
    else:
        problems = verify_structure(obj.paths)
    payload: dict[str, Any] = {
        "path": str(obj.paths.custom_tools_dir),
        "ready": not problems,
        "problems": problems,
        "execution": "never",
    }
    if profile is not None:
        known = list_profiles(obj.paths)
        if profile not in known:
            raise ConfigError(
                f"unknown profile: {profile}; known profiles: {', '.join(sorted(known))}"
            )
        payload["profile"] = profile
        payload["render_problems"] = []
        payload["tools"] = []
        payload["mount"] = None
        if not problems:
            try:
                rendered = materialize_profile_tools(obj.paths, profile)
            except ConfigError as exc:
                payload["render_problems"].append(str(exc))
            else:
                payload["tools"] = [tool.name for tool in tools_for_profile(obj.paths, profile)]
                payload["mount"] = str(rendered) if rendered is not None else None
                payload["ready"] = True
    if json_output or obj.json_output:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        console.print(yaml.safe_dump(payload, sort_keys=False))
    if not payload["ready"]:
        raise typer.Exit(code=1)


@custom_tools_app.command("show")
def custom_tools_show(
    ctx: typer.Context,
    profile: str = typer.Argument(..., help="Profile name, e.g. web-security."),
) -> None:
    """Show the custom tools a profile's runners would actually see."""

    obj = get_context(ctx)
    known = list_profiles(obj.paths)
    if profile not in known:
        raise ConfigError(
            f"unknown profile: {profile}; known profiles: {', '.join(sorted(known))}"
        )
    try:
        tools = tools_for_profile(obj.paths, profile)
        rendered = materialize_profile_tools(obj.paths, profile)
    except ConfigError as exc:
        raise ConfigError(f"{exc}; run 'haibox custom-tools init' first") from exc
    if not custom_tools_available(obj.paths):
        raise ConfigError(
            "custom tools are not initialized or invalid; "
            "run 'haibox custom-tools init' first"
        )
    payload = {
        "profile": profile,
        "mount": str(rendered) if rendered is not None else None,
        "tools": [tool.model_dump(mode="json") for tool in tools],
    }
    if obj.json_output:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    if not tools:
        console.print(f"No custom tools are visible to [bold]{escape(profile)}[/bold].")
        return
    table = Table(title=f"Custom tools for {profile}")
    table.add_column("Name", no_wrap=True)
    table.add_column("Description")
    table.add_column("SHA-256", no_wrap=True)
    for tool in tools:
        table.add_row(escape(tool.name), escape(tool.description), tool.sha256[:12])
    console.print(table, crop=False)
    console.print(f"Mount: [bold]{escape(str(rendered))}[/bold]")


@custom_tools_app.command("check-reader")
def custom_tools_check_reader(
    ctx: typer.Context,
    uid: int = typer.Option(..., "--uid", help="Runner UID to check."),
    gid: int = typer.Option(..., "--gid", help="Runner GID to check."),
    profile: str | None = typer.Option(
        None,
        "--profile",
        help="Check the rendered mount a profile's runner would receive instead.",
    ),
) -> None:
    """Check that a runner identity can read the mounted directory."""

    obj = get_context(ctx)
    if profile is None:
        if not custom_tools_available(obj.paths):
            raise ConfigError("custom tools are not initialized or invalid")
        target = obj.paths.custom_tools_dir
    else:
        known = list_profiles(obj.paths)
        if profile not in known:
            raise ConfigError(
                f"unknown profile: {profile}; known profiles: {', '.join(sorted(known))}"
            )
        try:
            rendered = materialize_profile_tools(obj.paths, profile)
        except ConfigError as exc:
            raise ConfigError(f"{exc}; run 'haibox custom-tools init' first") from exc
        if rendered is None:
            console.print(
                f"Profile [bold]{escape(profile)}[/bold] has no custom tools; "
                "no mount is added."
            )
            return
        target = rendered
    ensure_custom_tools_readable(target, uid, gid)
    console.print(f"Custom tools are readable by {uid}:{gid}.")
