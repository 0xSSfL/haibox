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

import contextlib
import os
import time
from collections.abc import Iterator
from typing import Any

import typer

from haibox.cli import ui
from haibox.cli.container_cmd import _ensure_running
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import HAIBOXError, ScopeDeniedError
from haibox.evidence import EvidenceStore
from haibox.models import ActionClass, Engagement
from haibox.runtime.base import ContainerRuntime
from haibox.scope import ScopePreflight, compute_scope_hash, preflight_argv
from haibox.transcript import (
    capture as capture_transcript,
)
from haibox.transcript import (
    container_path,
    open_log_dir,
    purge_stale,
    reserve_name,
    wrap_argv,
    wrap_interactive,
)
from haibox.utils.redact import redact_args

_ACTION_CLASS_HELP = (
    "Declared blast radius of this command. 'exploit' requires an explicit "
    "confirmation and is recorded in the command log."
)


def scope_hash_of(scope: Any) -> str:
    """Hash a scope document, so a decision can be tied to one exact scope."""

    return compute_scope_hash(scope)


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


@contextlib.contextmanager
def _log_dir(obj: AppContext, engagement: Engagement) -> Iterator[int]:
    """Open the workspace log directory before the recorder needs it.

    The directory is runner-writable, so it is opened no-follow and every later
    operation (stale sweep, read, unlink) is relative to this descriptor.
    """

    fd = open_log_dir(obj.paths.workspace_dir(engagement.id))
    try:
        with contextlib.suppress(OSError):
            purge_stale(fd)
        yield fd
    finally:
        os.close(fd)


def _recorder_available(runtime: ContainerRuntime, container: str) -> bool:
    """Probe for ``script`` before wrapping a command with it."""

    try:
        result = runtime.exec_capture(
            container, ["/bin/sh", "-c", "command -v script >/dev/null 2>&1"]
        )
    except Exception:  # noqa: BLE001 - a probe failure means "not recorded"
        return False
    return result.exit_code == 0


def _prepare_log_dir(obj: AppContext, engagement: Engagement, *, prefix: str) -> str:
    """Create and sweep the log directory, then claim a transcript name.

    The claimed name is returned, or "" when the directory cannot be used.  It
    is reserved exclusively so a runner cannot plant a symlink where the
    recorder is about to write.
    """

    try:
        with _log_dir(obj, engagement) as dir_fd:
            return reserve_name(dir_fd, prefix)
    except (OSError, HAIBOXError) as exc:
        ui.warn(f"cannot prepare the log directory: {exc}")
        return ""


def _capture_transcript(
    obj: AppContext, engagement: Engagement, name: str, command_id: str
) -> None:
    """Redact, store, and audit a captured transcript."""

    try:
        with _log_dir(obj, engagement) as dir_fd:
            result = capture_transcript(
                EvidenceStore(obj.paths.evidence_dir(engagement.id)),
                name,
                dir_fd=dir_fd,
                command_id=command_id,
            )
    except (OSError, HAIBOXError) as exc:
        ui.warn(f"cannot capture the transcript: {exc}")
        return
    if not result.removed:
        ui.warn(
            "the recorded transcript could not be removed from the workspace; "
            "it stays there until the next capture sweeps it "
            f"({result.cleanup_error or 'unknown error'})"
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
    if not ui.confirm_strict(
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
    open_shell(obj, engagement, action_class=action_class, transcript=transcript)


def open_shell(
    obj: AppContext,
    engagement: Engagement,
    *,
    action_class: ActionClass = ActionClass.enumerate,
    transcript: bool = False,
) -> None:
    """Start and run one audited interactive session for a specific engagement.

    `up` calls this with the engagement it just started, so the shell it opens is
    the one the operator asked for, and it produces exactly the same audit and
    command-log entries as `haibox shell`.
    """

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
    capture_name = ""
    if transcript:
        if _recorder_available(runtime, name):
            capture_name = _prepare_log_dir(obj, engagement, prefix="shell")
        else:
            ui.warn("'script' is unavailable in the runner; the session is not recorded")
    obj.audit(
        "command.started",
        engagement=engagement.id,
        data={
            "container": name,
            "command": ["interactive shell"],
            "action_class": action_class.value,
        },
    )
    started = time.monotonic()
    code = 127
    shell_binary = "/bin/bash"
    captured = False
    command_id = ""
    try:
        if capture_name:
            code = runtime.exec_interactive(
                name, wrap_interactive(container_path(capture_name))
            )
        if not capture_name:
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
    finally:
        # Same rule as `run`: an aborted or failed session must not leave the
        # raw recording in the workspace, and a capture error must not mask the
        # original exception.
        if capture_name and not captured:
            with contextlib.suppress(Exception):
                _capture_transcript(obj, engagement, capture_name, command_id)
            captured = True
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

    if check_only and skip_scope_check:
        raise typer.BadParameter(
            "--check-only cannot be combined with --skip-scope-check: there "
            "would be nothing to check"
        )
    obj = get_context(ctx)
    engagement = EngagementManager(obj.paths).resolve(None)
    decision = _gate(obj, engagement, command, skip_scope_check=skip_scope_check)

    if check_only:
        if decision["skipped"]:
            ui.warn("the scope check was skipped; nothing was verified")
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
    # The gate ran before the confirmation prompt.  Refuse if the scope changed
    # in between, so a command never runs under a decision that no longer holds.
    current = EngagementManager(obj.paths).require_active_scope(engagement.id)
    if scope_hash_of(current) != decision["scope_hash"]:
        obj.audit(
            "command.blocked",
            engagement=engagement.id,
            data={"command": redact_args(command), "reason": "scope changed before execution"},
        )
        raise ScopeDeniedError(
            "refusing to run: the engagement scope changed after the gate was evaluated"
        )
    capture_name = ""
    if transcript:
        if _recorder_available(runtime, name):
            capture_name = _prepare_log_dir(obj, engagement, prefix="run")
        else:
            ui.warn("'script' is unavailable in the runner; the command is not recorded")
    obj.audit(
        "command.started",
        engagement=engagement.id,
        data={
            "container": name,
            "command": redact_args(command),
            "action_class": action_class.value,
        },
    )
    started = time.monotonic()
    captured = False
    command_id = ""
    try:
        result = runtime.exec_capture(
            name,
            wrap_argv(command, container_path(capture_name)) if capture_name else command,
        )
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
    finally:
        # Capture on every exit path (interrupt, audit failure, echo error): the
        # recorder already wrote a file, and leaving it raw is the leak.
        if capture_name and not captured:
            with contextlib.suppress(Exception):
                _capture_transcript(obj, engagement, capture_name, command_id)
            captured = True
    if result.exit_code != 0:
        raise typer.Exit(code=result.exit_code)


def register(app: typer.Typer) -> None:
    app.command("shell")(shell)
    app.command("run")(run)
