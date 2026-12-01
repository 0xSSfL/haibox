"""Container lifecycle commands."""

from __future__ import annotations

import dataclasses
import json

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli import ui
from haibox.cli.context import AppContext, get_context
from haibox.custom_tools import ensure_custom_tools_readable, require_custom_tools
from haibox.engagement import EngagementManager
from haibox.errors import ContainerError
from haibox.models import Engagement
from haibox.runtime.base import ContainerRuntime
from haibox.runtime.egress_spec import EgressProxySpec
from haibox.runtime.spec import ContainerSpec, ensure_workspace_ownership, workspace_usage
from haibox.scope import compute_scope_hash, load_scope
from haibox.vpn import VpnStore
from haibox.vpn_gate import require_gateway

container_app = typer.Typer(help="Manage engagement containers.")
console = Console()


def _engagement(obj: AppContext, engagement_id: str | None) -> Engagement:
    return EngagementManager(obj.paths).resolve(engagement_id)


def require_vpn_gate(obj: AppContext, engagement: Engagement, runtime: ContainerRuntime) -> None:
    """Refuse to run an engagement that names a VPN without a proven tunnel.

    ``vpn_provider`` defaults to "local", which means no gateway is required.
    A named profile is a hard dependency: the gateway must exist as a managed
    container for that profile, be running, and pass the in-namespace probes.
    The runner itself keeps its original network shape; routing through the
    gateway is not implemented and is not claimed here. This gate exists so a
    stale gateway state cannot be mistaken for a working tunnel.
    """

    if engagement.vpn_provider == "local":
        return
    store = VpnStore(obj.paths)
    spec = store.gateway_spec(engagement.vpn_provider)
    require_gateway(runtime, spec)


def _spec(obj: AppContext, engagement: Engagement) -> ContainerSpec:
    return ContainerSpec.from_engagement(engagement, obj.paths)


def _require_custom_tools(obj: AppContext) -> None:
    """Refuse a runner start when initialized custom tools are broken.

    The mount is rendered from a verified manifest, so a tampered file simply
    vanishes from the mount. That is the right default for the runner, but the
    operator who added the tool has to be told rather than quietly handed a
    container without it.
    """

    require_custom_tools(obj.paths)


def _ensure_scoped_policy(
    obj: AppContext,
    engagement: Engagement,
    spec: ContainerSpec,
    runtime: ContainerRuntime,
) -> None:
    """Load and verify the engagement allowlist before the runner starts.

    nftables state does not survive a host reboot, and a runner can be started
    long after its table was written.  Re-applying the current scope keeps the
    network layer from being missing or stale while the runner runs; the
    ruleset is add+flush, so a repeat is the same table with the same rules.
    """

    if engagement.runtime.network_mode != "scoped":
        return
    net_info = runtime.network_inspect(spec.network)
    if not net_info.internal:
        raise ContainerError(
            f"network {spec.network!r} is not internal; refusing to start a scoped "
            "runner on a network that can route off the bridge"
        )
    bridge = net_info.bridge_interface
    if bridge is None:
        raise ContainerError(
            f"network {spec.network!r} does not expose a bridge; refusing to start "
            "the runner without a network policy"
        )
    scope = load_scope(spec.scope_file)
    runtime.apply_policy(scope, bridge, engagement.id)
    runtime.verify_policy(scope, bridge, engagement.id)


def _egress_spec(obj: AppContext, engagement: Engagement) -> EgressProxySpec | None:
    """The egress proxy specification of an engagement, if it has one."""

    if not engagement.runtime.egress_proxy:
        return None
    return EgressProxySpec.from_engagement(engagement, obj.paths)


def _ensure_egress_proxy(
    obj: AppContext, engagement: Engagement, runtime: ContainerRuntime
) -> EgressProxySpec | None:
    """Create and start the egress proxy before the runner needs it.

    The runner is started only after the proxy is up: a runner whose proxy is
    missing would silently have no egress, and a tool that ignores the
    proxy variables would get a connection error rather than a silent
    failure.
    """

    spec = _egress_spec(obj, engagement)
    if spec is None:
        return None
    # The proxy joins the engagement network, so the network has to exist
    # before the proxy container is created: Docker cannot attach a
    # container to a network that is not there yet.
    profile = engagement.runtime.network_mode
    runtime.ensure_network(
        spec.network,
        engagement.id,
        None if profile == "none" else profile,
    )
    if runtime.inspect_container_optional(spec.name) is None:
        runtime.create_egress_proxy(spec)
        obj.audit(
            "egress_proxy.created",
            engagement=engagement.id,
            data={
                "name": spec.name,
                "image": spec.image,
                "network": spec.network,
                "egress_network": spec.egress_network,
                "port": spec.port,
            },
        )
    runtime.start_container(spec.name)
    return spec


def _ensure_running(obj: AppContext, engagement: Engagement) -> tuple[ContainerRuntime, str]:
    # Fail closed before any container work: an unbound, expired, or drifted
    # scope must not be able to reach a runner. The hash is carried into the
    # revalidation so the policy is applied to the scope that was checked.
    scope = EngagementManager(obj.paths).require_active_scope(engagement.id)
    scope_hash = compute_scope_hash(scope)
    runtime = obj.get_runtime()
    require_vpn_gate(obj, engagement, runtime)
    _require_custom_tools(obj)
    spec = _spec(obj, engagement)
    info = runtime.inspect_container_optional(spec.name)
    target = spec.name
    if info is None:
        _ensure_egress_proxy(obj, engagement, runtime)
        ensure_workspace_ownership(spec.workspace, spec.uid, spec.gid)
        ensure_custom_tools_readable(spec.custom_tools, spec.uid, spec.gid)
        # Creation applies the scoped policy itself, so it gets the same
        # validated hash: the adapter loads the scope from disk and must not
        # apply one the engagement never attested. Start the ID it returns.
        target = runtime.create_container(spec, scope_hash=scope_hash)
        obj.audit(
            "container.created",
            engagement=engagement.id,
            data={"name": spec.name, "image": spec.image},
        )
    elif not info.running:
        # A stopped runner keeps the policy from its creation; the scope may
        # have been re-bound since. Revalidate before it runs again, and start
        # the ID that was verified rather than the mutable name.
        target = runtime.reverify_container(spec, scope_hash=scope_hash)
    if info is None or not info.running:
        # ``reverify_container`` re-applies and verifies the scoped policy for
        # an existing runner, which covers the reboot case the reload below
        # used to handle on its own.  The reload still runs first for the
        # create path, where there is no earlier container to revalidate.
        _ensure_scoped_policy(obj, engagement, spec, runtime)
        runtime.start_container(target)
        obj.audit(
            "container.started",
            engagement=engagement.id,
            data={"name": spec.name},
        )
    return runtime, spec.name


@container_app.command("create")
def container_create(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Create the engagement container without starting it."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    scope = EngagementManager(obj.paths).require_active_scope(engagement.id)
    runtime = obj.get_runtime()
    require_vpn_gate(obj, engagement, runtime)
    _require_custom_tools(obj)
    spec = _spec(obj, engagement)
    if runtime.inspect_container_optional(spec.name) is not None:
        raise ContainerError(f"container already exists: {spec.name}")
    ensure_workspace_ownership(spec.workspace, spec.uid, spec.gid)
    ensure_custom_tools_readable(spec.custom_tools, spec.uid, spec.gid)
    _ensure_egress_proxy(obj, engagement, runtime)
    container_id = runtime.create_container(spec, scope_hash=compute_scope_hash(scope))
    obj.audit(
        "container.created",
        engagement=engagement.id,
        data={"name": spec.name, "image": spec.image},
    )
    console.print(f"Created container [bold]{spec.name}[/bold] ({container_id[:12]})")


@container_app.command("start")
def container_start(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Start the engagement container."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    scope = EngagementManager(obj.paths).require_active_scope(engagement.id)
    runtime = obj.get_runtime()
    require_vpn_gate(obj, engagement, runtime)
    spec = _spec(obj, engagement)
    _ensure_egress_proxy(obj, engagement, runtime)
    _ensure_scoped_policy(obj, engagement, spec, runtime)
    # Start the container that was verified, not a name that can be re-pointed.
    target = runtime.reverify_container(spec, scope_hash=compute_scope_hash(scope))
    runtime.start_container(target)
    obj.audit("container.started", engagement=engagement.id, data={"name": spec.name})
    console.print(f"Started [bold]{spec.name}[/bold]")


@container_app.command("stop")
def container_stop(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Stop the engagement container."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    runtime = obj.get_runtime()
    spec = _spec(obj, engagement)
    runtime.stop_container(spec.name)
    obj.audit("container.stopped", engagement=engagement.id, data={"name": spec.name})
    console.print(f"Stopped [bold]{spec.name}[/bold]")


@container_app.command("restart")
def container_restart(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Restart the engagement container."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    scope = EngagementManager(obj.paths).require_active_scope(engagement.id)
    runtime = obj.get_runtime()
    require_vpn_gate(obj, engagement, runtime)
    spec = _spec(obj, engagement)
    _ensure_egress_proxy(obj, engagement, runtime)
    _ensure_scoped_policy(obj, engagement, spec, runtime)
    target = runtime.reverify_container(spec, scope_hash=compute_scope_hash(scope))
    runtime.restart_container(target)
    obj.audit("container.restarted", engagement=engagement.id, data={"name": spec.name})
    console.print(f"Restarted [bold]{spec.name}[/bold]")


@container_app.command("rm")
def container_remove(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    force: bool = typer.Option(False, "--force", help="Force removal of a running container."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Remove the engagement container."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    runtime = obj.get_runtime()
    spec = _spec(obj, engagement)
    if not yes:
        typer.confirm(f"Remove container {spec.name!r}?", abort=True)
    runtime.remove_container(spec.name, force=force)
    obj.audit("container.removed", engagement=engagement.id, data={"name": spec.name})
    console.print(f"Removed [bold]{spec.name}[/bold]")
    # The proxy is a component of the same engagement: leaving it behind
    # would keep a container with a default route to the host alive.
    proxy = _egress_spec(obj, engagement)
    if proxy is not None and runtime.inspect_container_optional(proxy.name) is not None:
        runtime.remove_container(proxy.name, force=True)
        obj.audit(
            "egress_proxy.removed",
            engagement=engagement.id,
            data={"name": proxy.name},
        )
        console.print(f"Removed [bold]{proxy.name}[/bold]")


@container_app.command("ps")
def container_ps(
    ctx: typer.Context,
    all_containers: bool = typer.Option(
        True, "--all/--running", help="Show stopped containers too."
    ),
) -> None:
    """List HAIBOX-managed containers."""

    obj = get_context(ctx)
    containers = obj.get_runtime().list_containers(all=all_containers)
    if not containers:
        ui.get_console().print("[haibox.muted]No HAIBOX containers.[/haibox.muted]")
        return
    ui.get_console().print("[haibox.section]▸ Available containers[/haibox.section]")
    table = Table(box=box.ROUNDED, border_style="haibox.border", show_header=True)
    table.add_column("Container tag", style="bold white")
    table.add_column("Engagement", style="haibox.muted")
    table.add_column("State")
    table.add_column("Health")
    table.add_column("Image", style="haibox.info")
    for item in containers:
        state_badge = (
            "[haibox.ok]Running[/haibox.ok]"
            if item.state == "running"
            else f"[haibox.muted]{escape(item.state)}[/haibox.muted]"
        )
        table.add_row(
            escape(item.name),
            escape(item.engagement or ""),
            state_badge,
            escape(item.health or "-"),
            escape(item.image),
        )
    ui.get_console().print(table)


@container_app.command("stats")
def container_stats(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Show one read-only resource sample and the uptime of the runner.

    This never changes the container shape: it is ``docker stats`` plus the
    start time from ``docker inspect``.
    """

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    runtime = obj.get_runtime()
    spec = _spec(obj, engagement)
    name = spec.name
    info = runtime.inspect_container(name)
    stats = runtime.container_stats(name)
    uptime = info.uptime_seconds
    workspace_bytes = workspace_usage(spec.workspace)
    payload = {
        "container": name,
        "state": info.state,
        "health": info.health or "none",
        "uptime_seconds": uptime,
        "cpu_percent": stats.cpu_percent,
        "memory": f"{stats.memory_usage} / {stats.memory_limit}",
        "memory_percent": stats.memory_percent,
        "network_io": stats.network_io,
        "block_io": stats.block_io,
        "pids": stats.pids,
        "workspace_bytes": workspace_bytes,
        "workspace_quota": spec.workspace_quota or "none",
    }
    obj.audit("container.stats", engagement=engagement.id, data={"name": name})
    if obj.json_output:
        ui.console.print_json(json.dumps(payload, sort_keys=True))
        return
    table = Table(box=box.ROUNDED, border_style="haibox.border", show_header=False)
    table.add_column("Field", style="haibox.key")
    table.add_column("Value")
    for key in sorted(payload):
        value = payload[key]
        if key == "uptime_seconds":
            value = _duration(int(value)) if value is not None else "not running"
        table.add_row(escape(str(key)), escape(str(value)))
    ui.get_console().print(table)


def _duration(seconds: int) -> str:
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m {rest}s"
    if minutes:
        return f"{minutes}m {rest}s"
    return f"{rest}s"


@container_app.command("inspect")
def container_inspect(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Inspect the engagement container."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    info = obj.get_runtime().inspect_container(_spec(obj, engagement).name)
    typer.echo(json.dumps(dataclasses.asdict(info), indent=2, sort_keys=True))


@container_app.command("logs")
def container_logs(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    tail: int = typer.Option(200, "--tail", "-n", help="Number of lines."),
) -> None:
    """Show engagement container logs."""

    obj = get_context(ctx)
    engagement = _engagement(obj, engagement_id)
    output = obj.get_runtime().container_logs(_spec(obj, engagement).name, tail=tail)
    typer.echo(output, nl=not output.endswith("\n"))
