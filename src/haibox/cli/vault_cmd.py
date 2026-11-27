"""The `haibox vault` commands.

The vault is the storage that the `haibox-vault` identity owns: the secret
stores and the audit chains.  It is separate from the engagement directories,
so the workspace, the scope file, and the evidence stay reachable for the
runner identity while the secrets and the audit chain do not.
"""

from __future__ import annotations

import json

import typer
from rich.console import Console
from rich.table import Table

from haibox.cli.context import AppContext, get_context
from haibox.engagement import EngagementManager
from haibox.vault import Vault

vault_app = typer.Typer(help="Manage the haibox-vault identity and its storage.")
console = Console()


def _vault(obj: AppContext) -> Vault:
    if obj.vault is None:
        return Vault(obj.paths, runner_uid=obj.config.defaults.uid)
    return obj.vault


@vault_app.command("status")
def vault_status(ctx: typer.Context) -> None:
    """Report the vault identity, its storage, and what is still missing."""

    obj = get_context(ctx)
    status = _vault(obj).status()
    if obj.json_output:
        typer.echo(json.dumps(status.describe(), indent=2, sort_keys=True))
        return
    table = Table(title="haibox-vault")
    table.add_column("Property")
    table.add_column("Value", overflow="fold")
    table.add_row("path", str(status.path))
    table.add_row(
        "identity",
        status.identity.describe() if status.identity else "not configured",
    )
    table.add_row("exists", "yes" if status.exists else "no")
    if status.exists:
        table.add_row("owner", f"{status.owner_uid}:{status.owner_gid}")
        table.add_row("mode", f"{status.mode:04o}")
    table.add_row("provisioned", "yes" if status.provisioned else "no")
    console.print(table, crop=False)
    for problem in status.problems:
        console.print(f"[yellow]problem:[/yellow] {problem}")
    for warning in status.warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")
    for action in status.actions:
        console.print(f"[cyan]next:[/cyan] {action}")


@vault_app.command("init")
def vault_init(ctx: typer.Context) -> None:
    """Create the vault storage and hand it to the vault identity.

    The directories are created with mode 0700.  When the CLI does not run as
    root the ownership cannot be changed, and the command says which command
    an administrator has to run.
    """

    obj = get_context(ctx)
    status = _vault(obj).initialise()
    if obj.json_output:
        typer.echo(json.dumps(status.describe(), indent=2, sort_keys=True))
        return
    console.print(f"Vault storage: {status.path}")
    for problem in status.problems:
        console.print(f"[yellow]problem:[/yellow] {problem}")
    for warning in status.warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")


@vault_app.command("migrate")
def vault_migrate(
    ctx: typer.Context,
    engagement_id: list[str] | None = typer.Option(
        None, "--engagement", help="Engagement to migrate (default: every engagement)."
    ),
) -> None:
    """Move the secrets and audit chains into the vault.

    Every legacy file is copied, verified byte for byte, and only then
    removed.
    """

    obj = get_context(ctx)
    vault = _vault(obj)
    vault.require()
    ids = list(engagement_id or [])
    if not ids:
        ids = [engagement.id for engagement in EngagementManager(obj.paths).list()]
    moved = vault.migrate(ids)
    obj.audit(
        "vault.migrated",
        data={"moved": len(moved), "engagements": ids},
    )
    if obj.json_output:
        typer.echo(json.dumps({"moved": moved}, indent=2, sort_keys=True))
        return
    if not moved:
        console.print("Nothing to migrate.")
        return
    table = Table(title="Migrated into the vault")
    table.add_column("Kind")
    table.add_column("Engagement")
    table.add_column("From")
    table.add_column("To")
    for item in moved:
        table.add_row(item["kind"], item["engagement"], item["from"], item["to"])
    console.print(table, crop=False)


__all__ = ["vault_app"]
