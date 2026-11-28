"""Engagement lifecycle commands."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import typer
import yaml
from pydantic import ValidationError as PydanticValidationError
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.archive import export_engagement, import_engagement, verify_archive
from haibox.cli import ui
from haibox.cli.context import get_context
from haibox.engagement import EngagementManager
from haibox.errors import EngagementError, ValidationError
from haibox.models import Healthcheck, Scope
from haibox.profiles import load_profile
from haibox.retention import gib, usage
from haibox.runtime.egress_lifecycle import stop_egress_proxy
from haibox.runtime.egress_spec import EgressProxySpec
from haibox.scope import validate_scope
from haibox.utils.time import parse_timestamp

engagement_app = typer.Typer(help="Create and manage engagements.")
console = Console()


def _scope(
    targets: list[str] | None,
    excludes: list[str] | None,
    ports: list[int] | None,
    notes: str,
    *,
    allow_empty: bool = False,
) -> Scope:
    """Build a scope and compile it before anything is written.

    ``Scope`` only trims its entries; the matcher compiles them later.  A scope
    that loads but does not compile fails closed and silently denies every
    target, so a create path has to compile it first (see ``validate_scope``).
    The returned scope is the normalised form, which keeps the on-disk file
    identical to what the matcher compiles.
    """

    try:
        scope = Scope(
            allowed=targets or [],
            excluded=excludes or [],
            allowed_ports=ports or [],
            notes=notes,
        )
    except PydanticValidationError as exc:
        raise ValidationError(f"invalid scope: {exc}") from exc
    validation = validate_scope(scope, allow_empty=allow_empty)
    if not validation.valid:
        raise ValidationError(
            "invalid scope: " + "; ".join(validation.errors)
        )
    return validation.normalised


def _parse_time(value: str | None, flag: str) -> datetime | None:
    """Parse an ISO-8601 timestamp that must carry a timezone."""

    if value is None:
        return None
    try:
        return parse_timestamp(value)
    except ValueError as exc:
        raise ValidationError(f"{flag}: {exc}") from exc


@engagement_app.command("init")
def engagement_init(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement identifier."),
    name: str | None = typer.Option(None, "--name", help="Human-readable name."),
    profile: str | None = typer.Option(None, "--profile", help="Profile name."),
    target: list[str] | None = typer.Option(
        None, "--target", "-t", help="Allowed target. Repeat for multiple targets."
    ),
    exclude: list[str] | None = typer.Option(
        None, "--exclude", "-x", help="Excluded target or CIDR. Repeat as needed."
    ),
    allowed_port: list[int] | None = typer.Option(
        None, "--allowed-port", "-p", help="Allowed port. Repeat as needed."
    ),
    scope_notes: str = typer.Option("", "--scope-notes", help="Scope notes."),
    authorized_by: str = typer.Option(
        "",
        "--authorized-by",
        help="Person or role that authorised this engagement (recorded in the scope).",
    ),
    authorization_ref: str = typer.Option(
        "",
        "--authorization-ref",
        help="Ticket, contract, or statement-of-work reference for the authorisation.",
    ),
    not_before: str | None = typer.Option(
        None,
        "--not-before",
        help="ISO-8601 timestamp with timezone before which the scope is not valid.",
    ),
    expires: str | None = typer.Option(
        None,
        "--expires",
        help="ISO-8601 timestamp with timezone after which the scope is not valid.",
    ),
    image: str | None = typer.Option(None, "--image", help="Override the profile image."),
    cpus: float | None = typer.Option(None, "--cpus", help="CPU limit."),
    memory: str | None = typer.Option(None, "--memory", help="Memory limit, e.g. 4g."),
    pids_limit: int | None = typer.Option(None, "--pids-limit", help="PID limit."),
    uid: int | None = typer.Option(None, "--uid", help="Container UID."),
    gid: int | None = typer.Option(None, "--gid", help="Container GID."),
    notes: str = typer.Option("", "--notes", help="Engagement notes."),
    health_cmd: str | None = typer.Option(
        None, "--health-cmd", help="In-container health command, run with /bin/sh -c."
    ),
    workspace_quota: str | None = typer.Option(
        None,
        "--workspace-quota",
        help="Workspace disk quota, e.g. 2g (needs a storage driver with quota support).",
    ),
    health_interval: str = typer.Option("30s", "--health-interval", help="Probe interval."),
    health_timeout: str = typer.Option("5s", "--health-timeout", help="Probe timeout."),
    health_retries: int = typer.Option(3, "--health-retries", help="Failures before unhealthy."),
    health_start_period: str = typer.Option(
        "5s", "--health-start-period", help="Grace period before failures count."
    ),
    allow_empty_scope: bool = typer.Option(
        False, "--allow-empty-scope", help="Create an engagement that denies all targets."
    ),
    egress_proxy: bool = typer.Option(
        False,
        "--egress-proxy",
        help=(
            "Route the runner's outbound traffic through the scope-enforcing "
            "egress proxy (needs a 'scoped' profile)."
        ),
    ),
    egress_port: int = typer.Option(
        3129, "--egress-port", help="Port the egress proxy listens on."
    ),
    network: str | None = typer.Option(
        None,
        "--network",
        help="Override the profile network mode: isolated, scoped, or none.",
    ),
    require_vpn: str = typer.Option(
        "local",
        "--require-vpn",
        help=(
            "Require a verified VPN gateway for this named profile before a "
            "runner can start. Runner routing is not implemented."
        ),
    ),
    no_current: bool = typer.Option(False, "--no-current", help="Do not set as current."),
) -> None:
    """Create an engagement with a frozen runtime configuration."""

    obj = get_context(ctx)
    targets = target or []
    if not targets and not allow_empty_scope:
        raise EngagementError("at least one --target is required (or pass --allow-empty-scope)")
    scope = _scope(
        targets, exclude, allowed_port, scope_notes, allow_empty=allow_empty_scope
    )
    healthcheck: Healthcheck | None = None
    if health_cmd is not None:
        try:
            healthcheck = Healthcheck(
                command=health_cmd,
                interval=health_interval,
                timeout=health_timeout,
                retries=health_retries,
                start_period=health_start_period,
            )
        except PydanticValidationError as exc:
            raise ValidationError(f"invalid healthcheck: {exc}") from exc
    manager = obj.engagements()
    profile_name = profile or obj.config.defaults.profile
    not_before_at = _parse_time(not_before, "--not-before")
    expires_at = _parse_time(expires, "--expires")
    try:
        engagement = manager.create(
            engagement_id,
            name=name,
            profile_name=profile_name,
            scope=scope,
            image=image,
            cpus=cpus,
            memory=memory,
            pids_limit=pids_limit,
            uid=uid,
            gid=gid,
            notes=notes,
            healthcheck=healthcheck,
            workspace_quota=workspace_quota,
            egress_proxy=egress_proxy,
            egress_port=egress_port,
            network_mode=network,
            vpn_provider=require_vpn,
            authorized_by=authorized_by,
            authorization_ref=authorization_ref,
            not_before=not_before_at,
            expires=expires_at,
            set_current=not no_current,
        )
    except PydanticValidationError as exc:
        raise ValidationError(f"invalid engagement: {exc}") from exc

    loaded_profile = load_profile(engagement.profile, obj.paths)
    if loaded_profile.status != "active":
        console.print(
            f"[yellow]warning:[/yellow] profile {loaded_profile.name!r} is "
            f"{loaded_profile.status}; its image may not be buildable yet"
        )
    console.print(f"Engagement [bold]{engagement.id}[/bold] created")
    console.print(f"  workspace: {obj.paths.workspace_dir(engagement.id)}")
    console.print(f"  scope:     {obj.paths.scope_file(engagement.id)}")
    console.print(f"  container: {engagement.runtime.container_name}")
    console.print(f"  scope hash: {engagement.scope_hash}")
    if engagement.vpn_provider != "local":
        console.print(
            f"  VPN requirement: {engagement.vpn_provider} "
            "(runner start requires a verified gateway; routing is not implemented)"
        )


@engagement_app.command("usage")
def engagement_usage(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    max_workspace_gb: float | None = typer.Option(
        None,
        "--max-workspace-gb",
        help=(
            "Exit 1 when the workspace exceeds this size. Measurement only: "
            "HAIBOX does not enforce a disk quota."
        ),
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Measure the host-side footprint of an engagement."""

    obj = get_context(ctx)
    manager = EngagementManager(obj.paths)
    resolved = manager.resolve(engagement_id).id
    report = usage(obj.paths, resolved)
    workspace_bytes = next(
        (area.bytes for area in report.areas if area.name == "workspace"), 0
    )
    over = max_workspace_gb is not None and gib(workspace_bytes) > max_workspace_gb
    obj.audit(
        "engagement.usage_checked",
        engagement=resolved,
        data={
            "files": report.files,
            "bytes": report.bytes,
            "workspace_bytes": workspace_bytes,
            "max_workspace_gb": max_workspace_gb,
            "over_limit": over,
        },
    )
    if json_output or obj.json_output:
        typer.echo(
            json.dumps(
                {
                    **report.as_dict(),
                    "workspace_gib": round(gib(workspace_bytes), 3),
                    "max_workspace_gb": max_workspace_gb,
                    "over_limit": over,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        table = Table(title=f"Usage for {resolved}")
        table.add_column("Area")
        table.add_column("Files", justify="right")
        table.add_column("Bytes", justify="right")
        table.add_column("GiB", justify="right")
        for area in report.areas:
            table.add_row(
                escape(area.name),
                str(area.files),
                str(area.bytes),
                f"{gib(area.bytes):.3f}",
            )
        table.add_row(
            "total", str(report.files), str(report.bytes), f"{gib(report.bytes):.3f}"
        )
        console.print(table)
        console.print(
            "[haibox.muted]measurement only: HAIBOX does not enforce a disk quota[/haibox.muted]"
        )
    if over:
        console.print(
            f"[haibox.warn]workspace is over the {max_workspace_gb} GiB limit[/haibox.warn]"
        )
        raise typer.Exit(code=1)


@engagement_app.command("list")
def engagement_list(ctx: typer.Context) -> None:
    """List engagements."""

    obj = get_context(ctx)
    engagements = EngagementManager(obj.paths).list()
    if not engagements:
        ui.get_console().print("[haibox.muted]No engagements.[/haibox.muted]")
        return
    ui.get_console().print("[haibox.section]▸ Engagements[/haibox.section]")
    table = Table(box=box.ROUNDED, border_style="haibox.border", show_header=True)
    table.add_column("ID", style="bold white")
    table.add_column("Name", style="haibox.info")
    table.add_column("Profile", style="haibox.key")
    table.add_column("Status")
    table.add_column("Workspace", style="haibox.muted")
    for engagement in engagements:
        status_badge = (
            "[haibox.ok]active[/haibox.ok]"
            if engagement.status == "active"
            else f"[haibox.warn]{escape(engagement.status)}[/haibox.warn]"
        )
        table.add_row(
            escape(engagement.id),
            escape(engagement.name),
            escape(engagement.profile),
            status_badge,
            escape(str(obj.paths.workspace_dir(engagement.id))),
        )
    ui.get_console().print(table)


@engagement_app.command("show")
def engagement_show(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Show one engagement."""

    obj = get_context(ctx)
    engagement = EngagementManager(obj.paths).resolve(engagement_id)
    payload = engagement.model_dump(mode="json")
    if json_output:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        typer.echo(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True))


@engagement_app.command("use")
def engagement_use(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement identifier."),
) -> None:
    """Set the current engagement."""

    obj = get_context(ctx)
    EngagementManager(obj.paths).set_current(engagement_id)
    console.print(f"Current engagement: [bold]{engagement_id}[/bold]")


@engagement_app.command("current")
def engagement_current(ctx: typer.Context) -> None:
    """Print the current engagement."""

    obj = get_context(ctx)
    engagement = EngagementManager(obj.paths).current()
    if engagement is None:
        console.print("No current engagement.")
        raise typer.Exit(code=1)
    console.print(engagement.id)


@engagement_app.command("archive")
def engagement_archive(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Archive an engagement without deleting its data.

    Archiving is a revocation: the runner and the egress proxy are stopped so
    an archived engagement cannot keep scanning, and the scope change cannot
    keep a proxied connection open.
    """

    obj = get_context(ctx)
    manager = obj.engagements()
    engagement = manager.resolve(engagement_id)
    runtime = obj.get_runtime()
    proxy = stop_egress_proxy(engagement, obj.paths, runtime)
    if proxy is not None:
        obj.audit(
            "egress_proxy.stopped",
            engagement=engagement.id,
            data={"name": proxy.name, "reason": "engagement archived"},
        )
    # Read the name from the engagement record rather than building a full
    # container shape: archiving must work even when the recorded shape can no
    # longer be constructed (for example a legacy workspace-quota request).
    name = engagement.runtime.container_name
    info = runtime.inspect_container_optional(name)
    if info is not None and info.running:
        runtime.stop_container(name)
        obj.audit(
            "container.stopped",
            engagement=engagement.id,
            data={"name": name, "reason": "engagement archived"},
        )
    manager.archive(engagement.id)
    console.print(f"Archived engagement [bold]{escape(engagement.id)}[/bold]")


@engagement_app.command("destroy")
def engagement_destroy(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    force: bool = typer.Option(
        False, "--force", help="Remove a managed container/network and delete an active engagement."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
) -> None:
    """Delete an engagement and its local data."""

    obj = get_context(ctx)
    manager = obj.engagements()
    engagement = manager.resolve(engagement_id)
    if not yes:
        typer.confirm(
            f"Destroy engagement {engagement.id!r} and all local data?",
            abort=True,
        )

    runtime = obj.get_runtime()
    container_name = engagement.runtime.container_name
    network_name = engagement.runtime.network_name
    container = runtime.inspect_container_optional(container_name)
    if container is not None:
        if not force:
            raise EngagementError(
                f"container {container_name!r} still exists; remove it first or pass --force"
            )
        runtime.remove_container(container_name, force=True)
        obj.audit(
            "container.removed",
            engagement=engagement.id,
            data={"name": container_name},
        )
    if engagement.runtime.egress_proxy:
        # The proxy and its segment carry a default route off the host, so
        # they are removed with the engagement rather than left behind.
        proxy = EgressProxySpec.from_engagement(engagement, obj.paths)
        if runtime.inspect_container_optional(proxy.name) is not None:
            runtime.remove_container(proxy.name, force=True)
            obj.audit(
                "egress_proxy.removed",
                engagement=engagement.id,
                data={"name": proxy.name},
            )
        if runtime.network_exists(proxy.egress_network):
            runtime.egress_network_remove(proxy.egress_network, engagement.id)
            obj.audit(
                "network.removed",
                engagement=engagement.id,
                data={"name": proxy.egress_network},
            )
    if network_name != "none" and runtime.network_exists(network_name):
        if not force:
            raise EngagementError(
                f"network {network_name!r} still exists; remove it first or pass --force"
            )
        network_mode = engagement.runtime.network_mode
        runtime.network_remove(
            network_name,
            network_profile=network_mode if network_mode != "none" else None,
        )
        obj.audit(
            "network.removed",
            engagement=engagement.id,
            data={"name": network_name},
        )

    manager.destroy(engagement.id, force=force)
    console.print(f"Destroyed engagement [bold]{engagement.id}[/bold]")


@engagement_app.command("export")
def engagement_export(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Archive path; defaults to the platform archives directory."
    ),
    with_secrets: bool = typer.Option(
        False, "--with-secrets", help="Include the plaintext secret store."
    ),
) -> None:
    """Write a verifiable archive of the engagement's host-side data.

    Workspace, evidence, reports, and the audit chain are included.  Secrets
    are host-only and stay out unless --with-secrets is given.
    """

    obj = get_context(ctx)
    resolved = EngagementManager(obj.paths).resolve(engagement_id).id
    report = export_engagement(
        obj.paths,
        resolved,
        destination=Path(output) if output else None,
        include_secrets=with_secrets,
    )
    obj.audit(
        "engagement.exported",
        engagement=resolved,
        data={
            "archive": str(report.path),
            "sha256": report.sha256,
            "files": report.files,
            "secrets": report.includes_secrets,
        },
    )
    if obj.json_output:
        ui.console.print_json(
            json.dumps(
                {
                    "engagement": report.engagement_id,
                    "archive": str(report.path),
                    "sha256": report.sha256,
                    "files": report.files,
                    "bytes": report.size,
                    "includes_secrets": report.includes_secrets,
                },
                sort_keys=True,
            )
        )
        return
    console.print(f"Archive [bold]{escape(str(report.path))}[/bold]")
    console.print(f"  files:   {report.files}")
    console.print(f"  bytes:   {report.size}")
    console.print(f"  SHA-256: {report.sha256}")
    if report.includes_secrets:
        console.print(
            "  [haibox.warn]contains secrets in plaintext; protect the archive[/haibox.warn]"
        )


@engagement_app.command("import")
def engagement_import(
    ctx: typer.Context,
    archive: Path = typer.Argument(
        ..., exists=True, dir_okay=False, readable=True, help="Archive to restore."
    ),
    as_id: str | None = typer.Option(
        None, "--as", help="Restore under this engagement id instead of the archived one."
    ),
    force: bool = typer.Option(False, "--force", help="Replace an engagement that already exists."),
    check: bool = typer.Option(False, "--check", help="Verify the archive without restoring it."),
) -> None:
    """Verify an archive and restore it, without touching the container runtime."""

    obj = get_context(ctx)
    if check:
        manifest = verify_archive(archive)
        if obj.json_output:
            ui.console.print_json(
                json.dumps(
                    {
                        "valid": True,
                        "engagement": manifest.engagement_id,
                        "files": len(manifest.files),
                        "secrets": manifest.includes_secrets,
                    },
                    sort_keys=True,
                )
            )
        else:
            console.print(
                f"Archive valid: {len(manifest.files)} files, "
                f"engagement [bold]{escape(manifest.engagement_id)}[/bold]"
            )
        if manifest.includes_secrets:
            console.print("[haibox.warn]contains plaintext secrets[/haibox.warn]")
        return

    report = import_engagement(obj.paths, archive, as_id=as_id, force=force, sink=obj.sink)
    console.print(f"Restored engagement [bold]{escape(report.engagement_id)}[/bold]")
    console.print(f"  files: {report.files}")
    console.print(
        f"  next:  uv run haibox engagement use {report.engagement_id} && "
        "uv run haibox container create"
    )


__all__ = ["engagement_app"]
