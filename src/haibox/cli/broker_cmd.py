"""CLI for the restricted AI broker.

This is the host-side control surface for ADR-0020.  It generates and
inspects the per-engagement broker credential, evaluates the policy a
brokered request must satisfy, and can serve that policy over a local
Unix-domain socket.  It never exposes the Docker socket, never grants an
``exploit`` approval, and the socket dispatcher only has read-only handlers.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.broker import (
    ALLOWED_OPERATIONS,
    BrokerCredential,
    BrokerRequest,
    broker_policy_for,
    load_token_digest,
    require_broker_request,
)
from haibox.broker_socket import BrokerLimits, BrokerServer, build_host_dispatcher
from haibox.cli.context import get_context
from haibox.errors import HAIBOXError
from haibox.models import ActionClass

broker_app = typer.Typer(help="Manage the restricted AI broker (ADR-0020).")
console = Console()


def _json_echo(obj, payload: dict) -> bool:
    if obj.json_output:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
        return True
    return False


@broker_app.command("init")
def broker_init(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement the broker serves."),
    force: bool = typer.Option(
        False, "--force", help="Replace an existing token (invalidates the old one)."
    ),
) -> None:
    """Generate the broker bearer token for an engagement.

    Only the SHA-256 digest is written to disk, mode ``0600``.  The token
    itself is printed once and never stored, so copy it into the AI client.
    """

    obj = get_context(ctx)
    paths = obj.paths
    manager = obj.engagements()
    engagement = manager.load(engagement_id)  # refuses an unknown engagement

    token_file = paths.broker_token_file(engagement_id)
    if (token_file.exists() or token_file.is_symlink()) and not force:
        raise HAIBOXError(
            f"a broker token already exists for {engagement_id}; pass --force to "
            "replace it (the old token stops working)"
        )
    if force and (token_file.exists() or token_file.is_symlink()):
        token_file.unlink()

    cred = BrokerCredential.generate(token_file)
    obj.audit(
        "broker.initialized",
        engagement=engagement_id,
        data={"digest_file": str(token_file), "operations": list(ALLOWED_OPERATIONS)},
    )
    if _json_echo(
        obj,
        {
            "engagement": engagement_id,
            "token_file": str(token_file),
            "token": cred._token,
            "ceilings": broker_policy_for(engagement).describe(),
        },
    ):
        return
    console.print(
        f"Broker token generated for [bold]{escape(engagement_id)}[/bold] "
        f"(digest at {escape(str(token_file))})."
    )
    console.print("Copy this token into the AI client; it is shown once:")
    console.print(f"[bold]{escape(cred._token)}[/bold]")


@broker_app.command("show")
def broker_show(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement to inspect."),
) -> None:
    """Show the broker policy and whether a token is configured."""

    obj = get_context(ctx)
    engagement = obj.engagements().load(engagement_id)
    policy = broker_policy_for(engagement)
    token_file = obj.paths.broker_token_file(engagement_id)
    configured = token_file.is_file() and not token_file.is_symlink()
    if _json_echo(obj, {**policy.describe(), "token_configured": configured}):
        return
    table = Table(title=f"Broker policy for {engagement_id}")
    table.add_column("Setting")
    table.add_column("Value")
    table.add_row("ceiling", policy.ceiling.value)
    table.add_row("operations", ", ".join(policy.approved_operations))
    table.add_row("token configured", "yes" if configured else "no")
    console.print(table)


@broker_app.command("verify")
def broker_verify(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement to verify."),
    token: str = typer.Option(
        "", "--token", help="Token to check. Prefer --token-stdin to avoid shell history."
    ),
    token_stdin: bool = typer.Option(
        False, "--token-stdin", help="Read the token from standard input."
    ),
) -> None:
    """Check a presented token and the policy, without running anything."""

    obj = get_context(ctx)
    engagement = obj.engagements().load(engagement_id)
    if token_stdin:
        token = typer.get_text_stream("stdin").read().strip()
    digest = load_token_digest(obj.paths.broker_token_file(engagement_id))
    policy = broker_policy_for(engagement)
    request = BrokerRequest(
        engagement_id=engagement_id,
        operation="engagement.status",
        action_class=ActionClass.read_only,
        token=token,
    )
    decision = require_broker_request(policy, request, digest)
    if not decision.allowed:
        obj.audit(
            "broker.token_rejected",
            engagement=engagement_id,
            data={"code": decision.code},
        )
        raise HAIBOXError(f"broker token rejected: {decision.reason}")
    obj.audit("broker.token_verified", engagement=engagement_id, data={"code": decision.code})
    if _json_echo(obj, decision.describe()):
        return
    console.print("Token accepted; the request is within the broker policy.")


@broker_app.command("decide")
def broker_decide(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement the request targets."),
    operation: str = typer.Argument(..., help="Broker operation, e.g. 'run'."),
    action_class: ActionClass = typer.Option(
        ActionClass.read_only, "--action-class", help="Declared blast radius of the request."
    ),
    token: str = typer.Option(
        "", "--token", help="Token to check. Prefer --token-stdin to avoid shell history."
    ),
    token_stdin: bool = typer.Option(
        False, "--token-stdin", help="Read the token from standard input."
    ),
) -> None:
    """Evaluate one request against the policy; exit 1 when refused.

    This is the dry-run the M4 exit criteria can be checked against: an
    over-ceiling or ``exploit`` request is refused before any runner runs.
    """

    obj = get_context(ctx)
    engagement = obj.engagements().load(engagement_id)
    if token_stdin:
        token = typer.get_text_stream("stdin").read().strip()
    digest = load_token_digest(obj.paths.broker_token_file(engagement_id))
    policy = broker_policy_for(engagement)
    request = BrokerRequest(
        engagement_id=engagement_id,
        operation=operation,
        action_class=action_class,
        token=token,
    )
    decision = require_broker_request(policy, request, digest)
    if _json_echo(obj, decision.describe()):
        if not decision.allowed:
            raise typer.Exit(code=1)
        return
    if decision.allowed:
        console.print(f"ALLOWED: {decision.reason}")
        return
    console.print(f"REFUSED [{escape(decision.code)}]: {escape(decision.reason)}")
    raise typer.Exit(code=1)


@broker_app.command("serve")
def broker_serve(
    ctx: typer.Context,
    engagement_id: str = typer.Argument(..., help="Engagement the broker serves."),
    socket_path: str = typer.Option(
        "", "--socket", help="Socket path. Defaults to <engagement dir>/broker/broker.sock."
    ),
    once: bool = typer.Option(
        False, "--once", help="Serve exactly one connection, then exit."
    ),
) -> None:
    """Serve the broker policy over a local Unix-domain socket.

    The socket is mode 0600 in a 0700 directory, accepts only this operating
    system user, and dispatches only the read-only handlers built here. The
    Docker socket is never exposed and no command is forwarded to a runner.
    """

    obj = get_context(ctx)
    engagement = obj.engagements().load(engagement_id)
    token_file = obj.paths.broker_token_file(engagement_id)
    if not token_file.is_file():
        raise HAIBOXError(
            f"no broker token for {engagement_id}; run 'haibox broker init "
            f"{engagement_id}' first"
        )
    digest = load_token_digest(token_file)
    policy = broker_policy_for(engagement)
    path = (
        obj.paths.broker_dir(engagement_id) / "broker.sock"
        if not socket_path
        else None
    )
    resolved = Path(socket_path).expanduser() if socket_path else path
    assert resolved is not None
    runtime = obj.get_runtime()
    dispatcher = build_host_dispatcher(obj.engagements(), runtime)
    server = BrokerServer(
        resolved,
        policy,
        digest,
        dispatcher,
        limits=BrokerLimits(),
    )
    obj.audit(
        "broker.served",
        engagement=engagement_id,
        data={
            "socket": str(resolved),
            "operations": list(dispatcher.operations()),
            "once": once,
        },
    )
    if not obj.json_output:
        console.print(
            f"Serving broker for [bold]{escape(engagement_id)}[/bold] at "
            f"{escape(str(resolved))}"
        )
        console.print(f"Read-only operations: {', '.join(dispatcher.operations())}")
        console.print("Press Ctrl+C to stop.")
    try:
        if once:
            server.serve_once()
        else:
            server.serve_forever()
    except KeyboardInterrupt:
        server.request_stop()
    finally:
        obj.audit("broker.stopped", engagement=engagement_id, data={"socket": str(resolved)})


__all__ = ["broker_app"]
