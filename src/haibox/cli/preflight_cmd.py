"""Readiness preflight and one-command start (`up`).

``preflight`` answers one question with one exit code: is this workstation and
this engagement ready to run, and if not, what exactly is wrong?  It aggregates
the checks that are otherwise spread across ``doctor``, ``scope binding``,
``audit verify``, and ``evidence verify``.

``up`` is the ergonomic wrapper: resolve or create the engagement, build the
image only when asked, start the runner through the validated path, and open a
shell.  It adds no privileged path of its own: every container operation goes
through the same deny-by-default specification and the same scope gate.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from typing import Any

import typer
from pydantic import ValidationError as PydanticValidationError
from rich import box
from rich.markup import escape
from rich.table import Table

from haibox.audit import AuditLog
from haibox.cli import ui
from haibox.cli.container_cmd import _ensure_running
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import EngagementError, HAIBOXError, ImageError, ScopeError
from haibox.evidence import EvidenceStore
from haibox.findings import FindingStore
from haibox.images.builder import ImageBuilder
from haibox.images.catalog import ImageCatalog
from haibox.models import Engagement, Scope
from haibox.profiles import list_profiles
from haibox.retention import gib, usage
from haibox.scope import check_scope_window, compute_scope_hash, validate_scope
from haibox.vpn import VpnStore
from haibox.vpn_gate import verify_gateway

console = ui.console


def _check(name: str, ok: bool, detail: str, *, blocking: bool = True) -> dict[str, Any]:
    return {"name": name, "ok": ok, "detail": detail, "blocking": blocking}


def _engagement_checks(
    obj: AppContext,
    engagement: Engagement,
    *,
    into: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    manager = EngagementManager(obj.paths)
    checks: list[dict[str, Any]] = into if into is not None else []

    try:
        scope = manager.scope(engagement.id)
    except HAIBOXError as exc:
        checks.append(_check("scope file", False, str(exc)))
        return checks

    validation = validate_scope(scope, allow_empty=True)
    checks.append(
        _check(
            "scope entries",
            validation.valid,
            "; ".join(validation.errors) if validation.errors else "all entries compile",
        )
    )

    recorded = manager.scope_binding(engagement.id)
    actual = compute_scope_hash(scope)
    checks.append(
        _check(
            "scope binding",
            recorded is not None and recorded == actual,
            "bound to the audit chain"
            if recorded == actual
            else "not bound: run 'haibox scope bind' after reviewing the file",
        )
    )

    window = check_scope_window(scope)
    checks.append(_check("scope window", window.active, window.reason))

    audit = AuditLog(obj.paths.engagement_audit_file(engagement.id))
    verification = audit.verify()
    checks.append(
        _check(
            "audit chain",
            verification.valid,
            f"{verification.entries} entries"
            if verification.valid
            else f"broken: {verification.error}",
        )
    )

    commands = CommandLog(obj.paths.commands_file(engagement.id)).verify(audit)
    checks.append(
        _check(
            "command log",
            commands.valid,
            f"{commands.entries} entries linked to the audit chain"
            if commands.valid
            else f"invalid: {commands.error}",
        )
    )

    evidence = EvidenceStore(obj.paths.evidence_dir(engagement.id)).verify()
    checks.append(
        _check(
            "evidence manifest",
            evidence.valid,
            f"{evidence.entries} entries"
            if evidence.valid
            else (
                f"{len(evidence.errors)} problem(s): "
                f"{evidence.errors[0] if evidence.errors else 'unknown'}"
            ),
        )
    )

    manifest = obj.paths.findings_file(engagement.id)
    try:
        added_events = [
            entry
            for entry in audit.read()
            if entry.get("event") == "finding.added" and entry.get("engagement") == engagement.id
        ]
        findings = FindingStore(manifest.parent).list()
    except HAIBOXError as exc:
        checks.append(_check("findings", False, str(exc)))
    else:
        if not manifest.exists() and added_events:
            # The store is created lazily, so absence is normal until the first
            # finding.  Absence *after* the audit chain recorded one is a hole.
            checks.append(
                _check(
                    "findings",
                    False,
                    f"manifest is missing but the audit chain records "
                    f"{len(added_events)} finding(s)",
                )
            )
        else:
            checks.append(_check("findings", True, f"{len(findings)} recorded"))

    workspace = obj.paths.workspace_dir(engagement.id)
    checks.append(
        _check(
            "workspace",
            workspace.is_dir(),
            str(workspace) if workspace.is_dir() else f"missing: {workspace}",
        )
    )

    if engagement.vpn_provider != "local":
        try:
            spec = VpnStore(obj.paths).gateway_spec(engagement.vpn_provider)
            result = verify_gateway(obj.get_runtime(), spec)
        except HAIBOXError as exc:
            checks.append(_check("vpn gateway", False, str(exc)))
        else:
            detail = ", ".join(
                name for name, ok in result.checks.items() if not ok
            ) or result.details.get("verdict", "unknown")
            checks.append(_check("vpn gateway", result.ready, detail))
    return checks


def _environment_checks(
    obj: AppContext, *, min_free_gb: float, into: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    checks = into if into is not None else []
    checks.extend(
        [
            _check("data directory", obj.paths.data_dir.is_dir(), str(obj.paths.data_dir)),
            _check(
                "config directory", obj.paths.config_dir.is_dir(), str(obj.paths.config_dir)
            ),
        ]
    )
    try:
        profiles = list_profiles(obj.paths)
        checks.append(_check("profiles", bool(profiles), f"{len(profiles)} profile(s)"))
    except HAIBOXError as exc:
        checks.append(_check("profiles", False, str(exc)))

    endpoint = obj.config.docker.host or obj.config.docker.context or "(implicit)"
    checks.append(
        _check(
            "docker endpoint policy",
            bool(obj.config.docker.host or obj.config.docker.context),
            str(endpoint),
        )
    )
    try:
        server = obj.get_runtime().ensure_available()
        checks.append(_check("docker daemon", True, f"server {server} via {endpoint}"))
    except HAIBOXError as exc:
        checks.append(_check("docker daemon", False, str(exc)))

    try:
        usage = shutil.disk_usage(obj.paths.data_dir)
    except OSError as exc:
        checks.append(_check("disk space", False, f"cannot measure: {exc}"))
    else:
        free_gb = usage.free / (1024**3)
        checks.append(
            _check(
                "disk space",
                free_gb >= min_free_gb,
                f"{free_gb:.1f} GiB free (minimum {min_free_gb:.1f} GiB)",
            )
        )
    return checks


def _guarded(
    name: str,
    check: Callable[..., list[dict[str, Any]]],
    *args: Any,
    into: list[dict[str, Any]] | None = None,
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Run one group of checks into ``into``; a crash becomes a failed check.

    The group's checks are collected in the caller's list, so a failure part-way
    through keeps the results already produced instead of discarding them. A
    preflight that aborts tells the operator nothing about the checks it never
    reached.
    """

    target = into if into is not None else []
    try:
        produced = check(*args, into=target, **kwargs)
        if produced is not target:
            target.extend(produced)
    except Exception as exc:  # noqa: BLE001 - reported as a failed check
        target.append(_check(name, False, f"{type(exc).__name__}: {exc}"))
    return target


def _image_check(obj: AppContext, engagement: Engagement) -> dict[str, Any]:
    try:
        present = obj.get_runtime().image_exists(engagement.image)
    except HAIBOXError as exc:
        return _check("image", False, str(exc))
    return _check(
        "image",
        present,
        engagement.image
        if present
        else f"missing: {engagement.image} (run 'haibox image build {engagement.profile}')",
    )


def _render(checks: list[dict[str, Any]], *, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps({"checks": checks}, indent=2, sort_keys=True))
        return
    table = Table(title="HAIBOX preflight", box=box.ROUNDED, border_style="haibox.border")
    table.add_column("Check", style="haibox.key")
    table.add_column("Status")
    table.add_column("Detail", style="haibox.muted")
    for check in checks:
        status = (
            "[haibox.ok]ok[/haibox.ok]" if check["ok"] else "[haibox.warn]fail[/haibox.warn]"
        )
        table.add_row(str(check["name"]), status, escape(str(check["detail"])))
    console.print(table)


def preflight(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(
        None, "--engagement", "-e", help="Check this engagement instead of the current one."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    min_free_gb: float = typer.Option(
        2.0, "--min-free-gb", help="Minimum free space on the data directory."
    ),
    max_workspace_gb: float | None = typer.Option(
        None, "--max-workspace-gb", help="Fail when the workspace exceeds this size."
    ),
) -> None:
    """Check that this workstation and engagement are ready to run."""

    obj = get_context(ctx)
    checks: list[dict[str, Any]] = []
    _guarded("workstation checks", _environment_checks, obj, min_free_gb=min_free_gb, into=checks)

    engagement: Engagement | None = None
    try:
        engagement = EngagementManager(obj.paths).resolve(engagement_id)
    except HAIBOXError as exc:
        checks.append(_check("engagement", False, str(exc)))
    else:
        checks.append(_check("engagement", True, f"{engagement.id} ({engagement.profile})"))
        checks.append(_image_check(obj, engagement))
        _guarded("engagement checks", _engagement_checks, obj, engagement, into=checks)
        if max_workspace_gb is not None:
            report = usage(obj.paths, engagement.id)
            workspace_bytes = next(
                (area.bytes for area in report.areas if area.name == "workspace"), 0
            )
            checks.append(
                _check(
                    "workspace size",
                    gib(workspace_bytes) <= max_workspace_gb,
                    f"{gib(workspace_bytes):.2f} GiB of {max_workspace_gb} GiB",
                )
            )

    _render(checks, as_json=json_output or obj.json_output)
    failed = [check["name"] for check in checks if not check["ok"] and check["blocking"]]
    obj.audit(
        "preflight.checked",
        engagement=engagement.id if engagement else None,
        data={
            "checks": len(checks),
            "failed": failed,
        },
    )
    if failed:
        if not (json_output or obj.json_output):
            ui.error(f"preflight failed: {', '.join(failed)}")
        raise typer.Exit(code=1)


def up(
    ctx: typer.Context,
    engagement_id: str | None = typer.Argument(None, help="Engagement identifier."),
    profile: str | None = typer.Option(
        None, "--profile", help="Profile to use when creating a new engagement."
    ),
    target: list[str] | None = typer.Option(
        None, "--target", "-t", help="Allowed target for a new engagement. Repeat as needed."
    ),
    build: bool = typer.Option(False, "--build", help="Build the image when it is missing."),
    open_shell: bool = typer.Option(
        True, "--shell/--no-shell", help="Open an interactive shell after starting."
    ),
) -> None:
    """Start the engagement and open a shell, through the validated path.

    This is convenience, not a shortcut: it reuses the deny-by-default container
    specification and the same scope gate as ``container create`` and ``run``.
    """

    obj = get_context(ctx)
    manager = EngagementManager(obj.paths)

    engagement: Engagement | None = None
    try:
        engagement = manager.load(engagement_id) if engagement_id else manager.resolve(None)
    except EngagementError:
        if not (profile and target):
            raise
    if engagement is None:
        engagement = manager.create(
            engagement_id or "engagement",
            profile_name=profile,
            scope=_scope_from_targets(target or []),
        )
        console.print(f"Engagement [bold]{engagement.id}[/bold] created")

    # Fail closed before touching the runtime.
    manager.require_active_scope(engagement.id)
    obj.audit("up.started", engagement=engagement.id, data={"image": engagement.image})

    runtime = obj.get_runtime()
    runtime.ensure_available()
    if not runtime.image_exists(engagement.image):
        if not build:
            raise ImageError(
                f"image {engagement.image} is missing; run 'haibox image build "
                f"{engagement.profile}' or re-run 'haibox up --build'"
            )
        manifest = ImageCatalog().load(engagement.profile)
        ImageBuilder(ImageCatalog(), runtime).build(manifest)
        obj.audit(
            "image.built",
            engagement=engagement.id,
            data={"image": manifest.image_ref, "via": "up"},
        )

    _, name = _ensure_running(obj, engagement)
    console.print(f"Runner [bold]{name}[/bold] is up for {engagement.id}")
    obj.audit("up.completed", engagement=engagement.id, data={"container": name})

    if not open_shell:
        return
    # Reuse the audited shell path so `up` produces the same command-log and
    # audit entries as `haibox shell`, but pass the engagement explicitly: the
    # shell must open for the engagement `up` started, not for whatever happens
    # to be current.
    from haibox.cli.execution_cmd import open_shell as open_shell_session

    open_shell_session(obj, engagement)


def _scope_from_targets(targets: list[str]) -> Scope:
    try:
        return Scope(allowed=list(targets))
    except PydanticValidationError as exc:
        raise ScopeError(f"invalid scope: {exc}") from exc


def register(app: typer.Typer) -> None:
    app.command("preflight")(preflight)
    app.command("up")(up)
