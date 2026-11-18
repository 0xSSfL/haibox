"""Interactive shell and one-off command execution.

Every command that reaches a runner passes three gates and leaves two records:

* the engagement's scope must be bound in the audit chain and its authorisation
  window must be open (`EngagementManager.require_active_scope`);
* an ``exploit``-class command needs an explicit confirmation;
* target literals in the argument vector are checked against the scope unless
  the operator opts out, and the opt-out itself is audited.

The two records are the command log entry and the ``command.executed`` audit
entry that carries its hash.  Both are host-only data.
"""

from __future__ import annotations

import time
from typing import Any

import typer

from haibox.cli import ui
from haibox.cli.container_cmd import _ensure_running
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import ScopeDeniedError
from haibox.evidence import EvidenceStore
from haibox.models import ActionClass, Engagement
from haibox.scope import ScopePreflight, preflight_argv
from haibox.transcript import (
    capture as capture_transcript,
)
from haibox.transcript import (
    container_path,
    transcript_name,
    wrap_argv,
    wrap_interactive,
)
from haibox.utils.redact import redact_args

_ACTION_CLASS_HELP = (
    "Declared blast radius of this command. 'exploit' requires an explicit "
    "confirmation and is recorded in the command log."
)


def _scope_decision(preflight: ScopePreflight, skipped: bool) -> dict[str, Any]:
    return {
        "scope_hash": "",
        "skipped": skipped,
        "checked": [
            {
                "target": decision.target,
                "port": decision.port,
                "allowed": decision.allowed,
                "reason": decision.reason,
            }
            for decision in preflight.decisions
        ],
    }


def _record(
    obj: AppContext,
    engagement: Engagement,
    container: str,
    argv: list[str],
    action_class: ActionClass,
    scope_decision: dict[str, Any],
    exit_code: int | None,
    duration_ms: int | None,
) -> str:
    entry = CommandLog(obj.paths.commands_file(engagement.id)).append(
        engagement=engagement.id,
        container=container,
        argv=argv,
        action_class=action_class.value,
        scope_decision=scope_decision,
        exit_code=exit_code,
        duration_ms=duration_ms,
    )
    obj.audit(
        "command.executed",
        engagement=engagement.id,
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
            "container": container,
            "command": list(entry.argv),
            "action_class": action_class.value,
            "scope_decision": entry.scope_decision,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
        },
    )
    return entry.id


def _capture_transcript(
    obj: AppContext, engagement: Engagement, name: str, command_id: str
) -> None:
    """Redact, store, and audit a captured transcript."""

    log_dir = obj.paths.workspace_dir(engagement.id) / "logs"
    try:
        log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        ui.warn(f"cannot prepare the log directory {log_dir}: {exc}")
        return
    result = capture_transcript(
        EvidenceStore(obj.paths.evidence_dir(engagement.id)),
        log_dir / name,
        command_id=command_id,
    )
    if result.error or result.evidence is None:
        obj.audit(
            "transcript.failed",
            engagement=engagement.id,
            data={"transcript": name, "command_id": command_id, "error": result.error},
        )
        ui.warn(f"transcript not captured: {result.error}")
        return
    obj.audit(
        "transcript.captured",
        engagement=engagement.id,
        data={
            "transcript": name,
            "command_id": command_id,
            "evidence_id": result.evidence.id,
            "sha256": result.evidence.sha256,
            "size": result.evidence.size,
            "redactions": result.redactions,
        },
    )


def _confirm_exploit(action_class: ActionClass) -> None:
    """An exploit-class command never runs on an implicit yes."""

    if action_class is not ActionClass.exploit:
        return
    if not ui.confirm(
        "Run an EXPLOIT-class command? This is recorded in the audit log.",
        default=False,
    ):
        ui.warn("exploit-class command cancelled")
        raise typer.Exit(code=1)


def _gate(
    obj: AppContext,
    engagement: Engagement,
    command: list[str],
    *,
    skip_scope_check: bool,
) -> dict[str, Any]:
    """Evaluate the scope gate and return the decision recorded with the command."""

    scope = EngagementManager(obj.paths).require_active_scope(engagement.id)
    preflight = preflight_argv(scope, command)
    decision = _scope_decision(preflight, skip_scope_check)
    decision["scope_hash"] = engagement.scope_hash
    if skip_scope_check:
        obj.audit(
            "command.scope_check_skipped",
            engagement=engagement.id,
            data={"command": redact_args(command), "scope_hash": engagement.scope_hash},
        )
        return decision
    if not preflight.allowed:
        obj.audit(
            "command.blocked",
            engagement=engagement.id,
            data={
                "command": redact_args(command),
                "violations": list(preflight.violations),
                "scope_hash": engagement.scope_hash,
            },
        )
        raise ScopeDeniedError(
            "refusing to run: "
            + "; ".join(preflight.violations)
            + " (re-run with --skip-scope-check only if you have verified the target)"
        )
    return decision


def shell(
    ctx: typer.Context,
    action_class: ActionClass = typer.Option(
        ActionClass.enumerate, "--action-class", help=_ACTION_CLASS_HELP
    ),
    transcript: bool = typer.Option(
        False,
        "--transcript",
        help=(
            "Record the session, redact it, and store it as evidence. Off by "
            "default: a transcript can capture secrets."
        ),
    ),
) -> None:
    """Open an interactive shell in the engagement container."""

    obj = get_context(ctx)
    engagement = EngagementManager(obj.paths).resolve(None)
    EngagementManager(obj.paths).require_active_scope(engagement.id)
    _confirm_exploit(action_class)
    runtime, name = _ensure_running(obj, engagement)
    decision = {
        "scope_hash": engagement.scope_hash,
        "skipped": True,
        "checked": [],
        "reason": "interactive shell: argv is not known in advance",
    }
    obj.audit(
        "shell.opened",
        engagement=engagement.id,
        data={"container": name, "transcript": transcript},
    )
    started = time.monotonic()
    capture_name = transcript_name("shell") if transcript else ""
    code = 127
    shell_binary = "/bin/bash"
    if transcript:
        code = runtime.exec_interactive(
            name, wrap_interactive(container_path(capture_name))
        )
        if code == 127:
            # ``script`` is not in this image; keep the shell usable and say so.
            ui.warn("'script' is unavailable in the runner; the session is not recorded")
            capture_name = ""
    if code == 127 or not transcript:
        code = runtime.exec_interactive(name, ["/bin/bash"])
        if code == 127:
            shell_binary = "/bin/sh"
            code = runtime.exec_interactive(name, [shell_binary])
    duration_ms = int((time.monotonic() - started) * 1000)
    obj.audit(
        "shell.closed",
        engagement=engagement.id,
        data={"container": name, "exit_code": code},
    )
    command_id = _record(
        obj,
        engagement,
        name,
        [shell_binary],
        action_class,
        decision,
        exit_code=code,
        duration_ms=duration_ms,
    )
    if capture_name:
        _capture_transcript(obj, engagement, capture_name, command_id)
    if code != 0:
        raise typer.Exit(code=code)


def run(
    ctx: typer.Context,
    command: list[str] = typer.Argument(
        ..., help="Command and arguments. Use -- before command options."
    ),
    action_class: ActionClass = typer.Option(
        ActionClass.enumerate, "--action-class", help=_ACTION_CLASS_HELP
    ),
    check_only: bool = typer.Option(
        False,
        "--check-only",
        help="Evaluate the scope gate and exit without running anything.",
    ),
    skip_scope_check: bool = typer.Option(
        False,
        "--skip-scope-check",
        help=(
            "Do not compare target literals in argv against the scope. The "
            "opt-out itself is recorded in the audit log."
        ),
    ),
    transcript: bool = typer.Option(
        False,
        "--transcript",
        help=(
            "Record the command output, redact it, and store it as evidence. "
            "Off by default: a transcript can capture secrets."
        ),
    ),
) -> None:
    """Run a one-off command in the engagement container."""

    obj = get_context(ctx)
    engagement = EngagementManager(obj.paths).resolve(None)
    decision = _gate(obj, engagement, command, skip_scope_check=skip_scope_check)

    if check_only:
        obj.audit(
            "command.checked",
            engagement=engagement.id,
            data={"command": redact_args(command), "scope_decision": decision},
        )
        checked = len(decision["checked"])
        ui.muted(
            f"scope gate passed for {checked} target literal(s); nothing was executed"
        )
        return

    _confirm_exploit(action_class)
    runtime, name = _ensure_running(obj, engagement)
    started = time.monotonic()
    capture_name = transcript_name("run") if transcript else ""
    result = runtime.exec_capture(
        name, wrap_argv(command, container_path(capture_name)) if capture_name else command
    )
    if capture_name and result.exit_code == 127:
        # ``script`` is missing from the image: run the command unwrapped
        # rather than reporting a failure that is really a missing recorder.
        ui.warn("'script' is unavailable in the runner; the command is not recorded")
        capture_name = ""
        result = runtime.exec_capture(name, command)
    duration_ms = int((time.monotonic() - started) * 1000)
    if result.stdout:
        typer.echo(result.stdout, nl=not result.stdout.endswith("\n"))
    if result.stderr:
        typer.echo(result.stderr, nl=not result.stderr.endswith("\n"), err=True)
    command_id = _record(
        obj,
        engagement,
        name,
        command,
        action_class,
        decision,
        exit_code=result.exit_code,
        duration_ms=duration_ms,
    )
    if capture_name:
        _capture_transcript(obj, engagement, capture_name, command_id)
    if result.exit_code != 0:
        raise typer.Exit(code=result.exit_code)


def register(app: typer.Typer) -> None:
    app.command("shell")(shell)
    app.command("run")(run)
