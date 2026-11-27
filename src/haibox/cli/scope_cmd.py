"""Scope inspection, validation, and editing commands.

The scope file is frozen into the engagement and mounted read-only into the
runner, so every write path must compile the entries first: a scope that loads
but does not compile fails closed later and silently denies every target.
"""

from __future__ import annotations

import contextlib
import json
from pathlib import Path

import click
import typer
from pydantic import ValidationError as PydanticValidationError
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli import ui
from haibox.cli.context import AppContext, get_context
from haibox.engagement import EngagementManager
from haibox.errors import ContainerError, ScopeError
from haibox.models import Engagement, Scope
from haibox.runtime.egress_lifecycle import refresh_egress_proxy
from haibox.scope import (
    ScopeDiff,
    ScopeMatcher,
    check_scope_window,
    compute_scope_hash,
    diff_scopes,
    scope_to_json,
    validate_scope,
)
from haibox.utils.time import iso_now

scope_app = typer.Typer(help="Inspect, validate, and edit engagement scope.")
console = Console()


def _engagement_id(obj: AppContext, value: str | None) -> str:
    return EngagementManager(obj.paths).resolve(value).id


def _parse_scope(text: str, source: str) -> Scope:
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScopeError(f"{source} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeError(f"{source} must contain a JSON object")
    try:
        return Scope.model_validate(raw)
    except PydanticValidationError as exc:
        raise ScopeError(f"{source} is not a valid scope: {exc}") from exc


def _read_scope_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ScopeError(f"cannot read {path}: {exc}") from exc


def _read_scope_file(path: str) -> Scope:
    return _parse_scope(_read_scope_text(path), path)


def _refresh_scoped_policy(obj: AppContext, engagement: Engagement, scope: Scope) -> str | None:
    """Rewrite the engagement's nftables allowlist so it matches the new scope.

    The table is compiled from the scope once, when the runner is created, and
    the proxy restart does not touch it.  Without this, tightening the scope
    would leave the network layer wider than the matcher for the lifetime of
    the bridge.  A policy that cannot be rewritten is fail-closed: the runner
    is stopped, because the old (wider) table is still in force.
    """

    if engagement.runtime.network_mode != "scoped":
        return None
    runtime = obj.get_runtime()
    name = engagement.runtime.container_name
    if runtime.inspect_container_optional(name) is None:
        return None
    net_info = runtime.network_inspect(engagement.runtime.network_name)
    bridge = net_info.bridge_interface
    if bridge is None:
        raise ContainerError(
            f"network {engagement.runtime.network_name!r} does not expose a bridge; "
            "the scope change cannot be applied to the network layer"
        )
    try:
        runtime.apply_policy(scope, bridge, engagement.id)
        runtime.verify_policy(scope, bridge, engagement.id)
    except Exception as exc:
        stopped = False
        with contextlib.suppress(Exception):
            runtime.stop_container(name)
            stopped = True
        with contextlib.suppress(Exception):
            obj.audit(
                "scope.policy_reload_failed",
                engagement=engagement.id,
                data={"bridge": bridge, "runner_stopped": stopped, "error": str(exc)},
            )
        raise
    return bridge


def _report_validation(result, *, as_json: bool, subject: str) -> None:
    if as_json:
        ui.console.print_json(
            json.dumps(
                {
                    "subject": subject,
                    "valid": result.valid,
                    "errors": list(result.errors),
                    "warnings": list(result.warnings),
                    "allowed": len(result.normalised.allowed),
                    "excluded": len(result.normalised.excluded),
                },
                sort_keys=True,
            )
        )
        return
    for warning in result.warnings:
        console.print(f"[haibox.warn]warning:[/haibox.warn] {escape(warning)}")
    for error in result.errors:
        console.print(f"[haibox.err]error:[/haibox.err] {escape(error)}")
    if result.valid:
        console.print(
            f"[haibox.ok]{escape(subject)} is valid[/haibox.ok] "
            f"({len(result.normalised.allowed)} allowed, "
            f"{len(result.normalised.excluded)} excluded)"
        )


def _report_diff(diff: ScopeDiff, *, had_port_list: bool) -> None:
    table = Table(box=box.SIMPLE_HEAD)
    table.add_column("Change")
    table.add_column("Entry")
    # Widening and narrowing are shown separately: an added exclusion or a
    # removed allow entry narrows the scope and must not read as "added".
    for entry in diff.added_allowed:
        table.add_row("[haibox.ok]allowed added[/haibox.ok]", escape(entry))
    for entry in diff.added_excluded:
        table.add_row("[haibox.warn]excluded added[/haibox.warn]", escape(entry))
    for entry in diff.removed_allowed:
        table.add_row("[haibox.err]allowed removed[/haibox.err]", escape(entry))
    for entry in diff.removed_excluded:
        table.add_row("[haibox.ok]excluded removed[/haibox.ok]", escape(entry))
    # A port list is an allow-list, so its direction depends on what was there:
    # the first entry narrows the scope, an extra entry widens the allow-list,
    # and removing the last one widens scope back to "any port".
    if had_port_list:
        added_label = "[haibox.err]port allowed[/haibox.err]"
        removed_label = "[haibox.warn]port restriction tightened[/haibox.warn]"
    else:
        added_label = "[haibox.ok]port restriction introduced[/haibox.ok]"
        removed_label = "[haibox.ok]port restriction removed[/haibox.ok]"
    for port in diff.added_ports:
        table.add_row(added_label, str(port))
    for port in diff.removed_ports:
        table.add_row(removed_label, str(port))
    if diff.notes_changed:
        table.add_row("[haibox.info]notes changed[/haibox.info]", "-")
    if diff.authorized_by_changed:
        table.add_row("[haibox.warn]authorised by changed[/haibox.warn]", "-")
    if diff.authorization_ref_changed:
        table.add_row("[haibox.warn]authorisation reference changed[/haibox.warn]", "-")
    if diff.window_changed:
        table.add_row("[haibox.warn]authorisation window changed[/haibox.warn]", "-")
    if not diff.changed:
        console.print("[haibox.muted]no differences[/haibox.muted]")
        return
    console.print(table)


@scope_app.command("show")
def scope_show(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Print the scope file mounted into the container."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    typer.echo(scope_to_json(EngagementManager(obj.paths).scope(resolved)), nl=False)


@scope_app.command("check")
def scope_check(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Host, URL, IP, or CIDR member to check."),
    port: int | None = typer.Option(None, "--port", "-p", help="Target port."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Evaluate a target against the engagement scope."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    scope = EngagementManager(obj.paths).scope(resolved)
    decision = ScopeMatcher(scope).check(target, port=port)
    obj.audit(
        "scope.checked",
        engagement=resolved,
        data={
            "target": decision.target,
            "port": decision.port,
            "allowed": decision.allowed,
            "reason": decision.reason,
        },
    )
    status = "green" if decision.allowed else "red"
    label = "allowed" if decision.allowed else "denied"
    target = escape(decision.target)
    if decision.port is not None:
        target += f":{decision.port}"
    console.print(f"[{status}]{label}[/] {target} — {escape(decision.reason)}")
    if not decision.allowed:
        raise typer.Exit(code=1)


@scope_app.command("validate")
def scope_validate(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    file: str | None = typer.Option(
        None, "--file", "-f", help="Validate this scope file instead of the engagement scope."
    ),
    allow_empty: bool = typer.Option(
        False, "--allow-empty", help="Accept a scope that allows no targets."
    ),
) -> None:
    """Compile a scope and report entries the matcher would reject."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if file:
        scope = _read_scope_file(file)
        subject = file
    else:
        scope = EngagementManager(obj.paths).scope(resolved)
        subject = str(obj.paths.scope_file(resolved))
    result = validate_scope(scope, allow_empty=allow_empty)
    obj.audit(
        "scope.validated",
        engagement=resolved,
        data={"subject": subject, "valid": result.valid, "errors": list(result.errors)},
    )
    _report_validation(result, as_json=obj.json_output, subject=subject)
    if not result.valid:
        raise typer.Exit(code=1)


@scope_app.command("binding")
def scope_binding(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
) -> None:
    """Show whether the scope file matches the hash in the audit chain.

    Exits 1 when the scope is unbound, drifted, or outside its window, so the
    check can gate a script the same way the runtime gates a container.
    """

    obj = get_context(ctx)
    manager = EngagementManager(obj.paths)
    resolved = _engagement_id(obj, engagement_id)
    scope = manager.scope(resolved)
    recorded = manager.scope_binding(resolved)
    actual = compute_scope_hash(scope)
    window = check_scope_window(scope)
    bound = recorded is not None and recorded == actual
    if obj.json_output:
        ui.console.print_json(
            json.dumps(
                {
                    "engagement": resolved,
                    "bound": bound,
                    "recorded_hash": recorded,
                    "actual_hash": actual,
                    "window_open": window.active,
                    "window_reason": window.reason,
                    "authorized_by": scope.authorized_by,
                    "authorization_ref": scope.authorization_ref,
                    "not_before": scope.not_before.isoformat() if scope.not_before else None,
                    "expires": scope.expires.isoformat() if scope.expires else None,
                },
                sort_keys=True,
            )
        )
    else:
        console.print(f"engagement:   {escape(resolved)}")
        console.print(f"recorded:     {escape(recorded or '(none: scope is not bound)')}")
        console.print(f"actual:       {actual}")
        console.print(f"window:       {escape(window.reason)}")
        if scope.authorized_by:
            console.print(f"authorised by: {escape(scope.authorized_by)}")
        if scope.authorization_ref:
            console.print(f"reference:    {escape(scope.authorization_ref)}")
        if bound and window.active:
            console.print("[haibox.ok]scope is bound and its window is open[/haibox.ok]")
        elif not bound:
            console.print(
                "[haibox.err]scope is not bound to the audit chain; "
                "review it and run 'haibox scope bind'[/haibox.err]"
            )
    obj.audit(
        "scope.binding_checked",
        engagement=resolved,
        data={
            "bound": bound,
            "recorded_hash": recorded,
            "actual_hash": actual,
            "window_open": window.active,
        },
    )
    if not bound or not window.active:
        raise typer.Exit(code=1)


@scope_app.command("bind")
def scope_bind(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
    allow_empty: bool = typer.Option(
        False, "--allow-empty", help="Accept a scope that allows no targets."
    ),
) -> None:
    """Attest the current scope file and record its hash in the audit chain.

    This is the explicit re-attestation path: it never bypasses validation and
    it refuses a file that no longer matches the frozen snapshot, so a swapped
    scope must go through ``scope edit`` (which shows the diff) first.
    """

    obj = get_context(ctx)
    manager = EngagementManager(obj.paths)
    resolved = _engagement_id(obj, engagement_id)
    current = manager.scope(resolved)
    validation = validate_scope(current, allow_empty=allow_empty)
    if not validation.valid:
        _report_validation(validation, as_json=False, subject=str(obj.paths.scope_file(resolved)))
        console.print("[haibox.err]not bound[/haibox.err]")
        raise typer.Exit(code=1)
    actual = compute_scope_hash(validation.normalised)
    if manager.scope_binding(resolved) == actual:
        console.print("[haibox.muted]scope is already bound to this hash[/haibox.muted]")
        return
    window = check_scope_window(validation.normalised)
    if not yes:
        typer.confirm(
            f"Attest the current scope for {resolved}? Window: {window.reason}",
            abort=True,
        )
    manager.set_scope(resolved, validation.normalised)
    console.print(f"Scope bound for [bold]{resolved}[/bold] ({actual})")
    if not window.active:
        console.print(f"[haibox.warn]warning:[/haibox.warn] {escape(window.reason)}")


@scope_app.command("diff")
def scope_diff(
    ctx: typer.Context,
    file: str = typer.Argument(..., help="Proposed scope file to compare against."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Compare the engagement scope with a proposed scope file.

    Exits 1 when the scopes differ, so it can gate a review step.
    """

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    current = EngagementManager(obj.paths).scope(resolved)
    proposed = _read_scope_file(file)
    validation = validate_scope(proposed, allow_empty=True)
    diff = diff_scopes(current, proposed)
    obj.audit(
        "scope.diffed",
        engagement=resolved,
        data={"file": file, "changed": diff.changed, "added": len(diff.added)},
    )
    if obj.json_output:
        ui.console.print_json(
            json.dumps(
                {
                    "changed": diff.changed,
                    "added": list(diff.added),
                    "removed": list(diff.removed),
                    "added_allowed": list(diff.added_allowed),
                    "added_excluded": list(diff.added_excluded),
                    "removed_allowed": list(diff.removed_allowed),
                    "removed_excluded": list(diff.removed_excluded),
                    "added_ports": list(diff.added_ports),
                    "removed_ports": list(diff.removed_ports),
                    "notes_changed": diff.notes_changed,
                    "authorized_by_changed": diff.authorized_by_changed,
                    "authorization_ref_changed": diff.authorization_ref_changed,
                    "window_changed": diff.window_changed,
                    "valid": validation.valid,
                    "errors": list(validation.errors),
                },
                sort_keys=True,
            )
        )
    else:
        _report_diff(diff, had_port_list=bool(current.allowed_ports))
        for error in validation.errors:
            console.print(f"[haibox.err]error:[/haibox.err] {escape(error)}")
    if diff.changed or not validation.valid:
        raise typer.Exit(code=1)


@scope_app.command("edit")
def scope_edit(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    file: str | None = typer.Option(
        None, "--file", "-f", help="Apply this file instead of opening an editor."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
    allow_empty: bool = typer.Option(
        False, "--allow-empty", help="Accept a scope that allows no targets."
    ),
) -> None:
    """Edit the scope, validate it, and freeze the new snapshot."""

    obj = get_context(ctx)
    manager = obj.engagements()
    resolved = _engagement_id(obj, engagement_id)
    current = manager.scope(resolved)

    text: str | None
    if file:
        text = _read_scope_text(file)
    else:
        text = click.edit(scope_to_json(current), extension=".json")
        if text is None:
            console.print("[haibox.muted]unchanged[/haibox.muted]")
            return

    proposed = _parse_scope(text, file or "edited buffer")
    validation = validate_scope(proposed, allow_empty=allow_empty)
    _report_validation(validation, as_json=False, subject=str(obj.paths.scope_file(resolved)))
    if not validation.valid:
        console.print("[haibox.err]not written[/haibox.err]")
        raise typer.Exit(code=1)

    diff = diff_scopes(current, validation.normalised)
    if not diff.changed:
        console.print("[haibox.muted]no change[/haibox.muted]")
        return
    _report_diff(diff, had_port_list=bool(current.allowed_ports))
    if not yes:
        typer.confirm("Freeze this scope into the engagement?", abort=True)
    manager.set_scope(resolved, validation.normalised)
    obj.audit(
        "scope.edited",
        engagement=resolved,
        data={
            "source": file or "editor",
            "added": list(diff.added),
            "removed": list(diff.removed),
            "allowed_ports_added": list(diff.added_ports),
            "allowed_ports_removed": list(diff.removed_ports),
            "at": iso_now(),
        },
    )
    # The proxy reads the scope file once, at start.  The scope file was just
    # replaced atomically, but the running container still holds the old inode
    # (and its connections), so it must be restarted to enforce the new scope.
    engagement = manager.load(resolved)
    bridge = _refresh_scoped_policy(obj, engagement, validation.normalised)
    if bridge is not None:
        obj.audit(
            "scope.policy_reloaded",
            engagement=resolved,
            data={"bridge": bridge, "at": iso_now()},
        )
    refreshed = refresh_egress_proxy(engagement, obj.paths, obj.get_runtime())
    if refreshed is not None:
        obj.audit(
            "egress_proxy.reloaded",
            engagement=resolved,
            data={"name": refreshed.name, "reason": "scope changed"},
        )
        console.print(
            f"Egress proxy [bold]{escape(refreshed.name)}[/bold] restarted with the new scope"
        )
    console.print(f"Scope frozen for [bold]{resolved}[/bold]")
