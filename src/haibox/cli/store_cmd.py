"""Evidence, secret, and audit commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.audit import AuditLog, reconcile_sink, sink_chain_state
from haibox.cli.context import AppContext, get_context
from haibox.engagement import EngagementManager
from haibox.evidence import DEFAULT_SEARCH_BYTES, EvidenceStore
from haibox.secrets import SecretStore

evidence_app = typer.Typer(help="Manage host-side evidence.")
secret_app = typer.Typer(help="Manage host-only engagement secrets.")
audit_app = typer.Typer(help="Verify and inspect audit logs.")
console = Console()


def _engagement_id(obj: AppContext, value: str | None) -> str:
    return EngagementManager(obj.paths).resolve(value).id


@evidence_app.command("add")
def evidence_add(
    ctx: typer.Context,
    source: Path = typer.Argument(
        ..., exists=True, dir_okay=False, readable=True, help="File to preserve as evidence."
    ),
    note: str = typer.Option("", "--note", help="Evidence note."),
    tag: list[str] | None = typer.Option(None, "--tag", help="Evidence tag."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Copy a file into the host-side evidence store."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved), sink=obj.sink, engagement=resolved)
    entry = store.add(source, note=note, tags=tag or [])
    obj.audit(
        "evidence.added",
        engagement=resolved,
        data={"id": entry.id, "sha256": entry.sha256, "size": entry.size},
    )
    console.print(f"Evidence [bold]{entry.id}[/bold]")
    console.print(f"  SHA-256: {entry.sha256}")
    console.print(f"  size:    {entry.size}")


def _print_evidence(entries, resolved: str) -> None:
    if not entries:
        console.print("No evidence.")
        return
    table = Table(title=f"Evidence for {resolved}")
    table.add_column("ID", no_wrap=True, min_width=35)
    table.add_column("Original name", no_wrap=True)
    table.add_column("Size")
    table.add_column("Added")
    table.add_column("Tags")
    table.add_column("Note")
    for entry in entries:
        table.add_row(
            escape(entry.id),
            escape(entry.original_name),
            str(entry.size),
            escape(entry.added_at),
            escape(", ".join(entry.tags)),
            escape(entry.note),
        )
    console.print(table, crop=False)


@evidence_app.command("list")
def evidence_list(
    ctx: typer.Context,
    tag: list[str] | None = typer.Option(None, "--tag", help="Only entries with this tag."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """List evidence entries, optionally filtered by tag."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved), sink=obj.sink, engagement=resolved)
    _print_evidence(store.search(tags=tag), resolved)


@evidence_app.command("search")
def evidence_search(
    ctx: typer.Context,
    query: str = typer.Argument("", help="Substring of the id, name, note, or tag."),
    tag: list[str] | None = typer.Option(None, "--tag", help="Only entries with this tag."),
    contents: bool = typer.Option(
        False, "--contents", help="Also scan file contents (capped, binary files are skipped)."
    ),
    max_bytes: int = typer.Option(
        DEFAULT_SEARCH_BYTES,
        "--max-bytes",
        help="Per-file byte cap when --contents is used.",
    ),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Search evidence metadata, optionally against file contents."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved), sink=obj.sink, engagement=resolved)
    entries = store.search(query, tags=tag, contents=contents, max_bytes=max_bytes)
    obj.audit(
        "evidence.searched",
        engagement=resolved,
        data={
            "query": query,
            "tags": tag or [],
            "contents": contents,
            "matches": len(entries),
        },
    )
    _print_evidence(entries, resolved)


@evidence_app.command("verify")
def evidence_verify(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Verify evidence files against the manifest."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    result = EvidenceStore(obj.paths.evidence_dir(resolved)).verify()
    obj.audit(
        "evidence.verified",
        engagement=resolved,
        data={"valid": result.valid, "entries": result.entries, "errors": result.errors},
    )
    if result.valid:
        console.print(f"Evidence valid ({result.entries} entries).")
        return
    for error in result.errors:
        console.print(f"[red]{error}[/red]")
    raise typer.Exit(code=1)


@evidence_app.command("rm")
def evidence_remove(
    ctx: typer.Context,
    evidence_id: str = typer.Argument(..., help="Evidence identifier."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Remove an evidence file and its manifest entry."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if not yes:
        typer.confirm(f"Remove evidence {evidence_id!r}?", abort=True)
    EvidenceStore(obj.paths.evidence_dir(resolved)).remove(evidence_id)
    obj.audit(
        "evidence.removed",
        engagement=resolved,
        data={"id": evidence_id},
    )
    console.print(f"Removed evidence [bold]{evidence_id}[/bold]")


@secret_app.command("set")
def secret_set(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Secret name."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """Store a secret without printing it."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    value = typer.prompt("Secret value", hide_input=True, confirmation_prompt=True)
    SecretStore(obj.paths.secrets_file(resolved), vault=obj.vault).set(name, value)
    obj.audit("secret.set", engagement=resolved, data={"name": name})
    console.print(f"Stored secret [bold]{name}[/bold]")


@secret_app.command("list")
def secret_list(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
) -> None:
    """List secret names and timestamps; values are never printed."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    entries = SecretStore(obj.paths.secrets_file(resolved), vault=obj.vault).list()
    if not entries:
        console.print("No secrets.")
        return
    table = Table(title=f"Secret names for {resolved}")
    table.add_column("Name")
    table.add_column("Created")
    table.add_column("Updated")
    for entry in entries:
        table.add_row(entry.name, entry.created_at.isoformat(), entry.updated_at.isoformat())
    console.print(table)


@secret_app.command("rm")
def secret_remove(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Secret name."),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Engagement identifier."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Remove a secret."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if not yes:
        typer.confirm(f"Remove secret {name!r}?", abort=True)
    SecretStore(obj.paths.secrets_file(resolved), vault=obj.vault).remove(name)
    obj.audit("secret.removed", engagement=resolved, data={"name": name})
    console.print(f"Removed secret [bold]{name}[/bold]")


def _audit_log(obj: AppContext, engagement_id: str | None) -> AuditLog:
    """The audit chain of an engagement or of the platform.

    The path comes from the path layout, so a configured `haibox-vault` owns
    the chain instead of the operator account.
    """

    if engagement_id:
        engagement = EngagementManager(obj.paths).resolve(engagement_id)
        return obj.audit_log(engagement.id, chain=engagement.id)
    return obj.audit_log(None)


@audit_app.command("verify")
def audit_verify(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Verify the engagement log instead of the platform log."
    ),
) -> None:
    """Verify the hash chain of an audit log."""

    obj = get_context(ctx)
    result = _audit_log(obj, engagement_id).verify()
    if result.valid:
        console.print(f"Audit log valid ({result.entries} entries).")
        return
    console.print(f"[red]Audit log invalid:[/red] {result.error}")
    raise typer.Exit(code=1)


@audit_app.command("tail")
def audit_tail(
    ctx: typer.Context,
    lines: int = typer.Option(20, "--lines", "-n", help="Number of entries."),
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Read the engagement log instead of the platform log."
    ),
) -> None:
    """Print recent audit entries."""

    if lines < 1:
        raise typer.BadParameter("lines must be positive")
    obj = get_context(ctx)
    for entry in _audit_log(obj, engagement_id).read(limit=lines):
        typer.echo(json.dumps(entry, sort_keys=True))


def _chains(obj: AppContext, requested: list[str] | None) -> list[str]:
    if requested:
        return list(requested)
    chains = ["platform"]
    for engagement in EngagementManager(obj.paths).list():
        chains.append(engagement.id)
    return chains


def _local_chain(obj: AppContext, chain: str) -> AuditLog:
    if chain == "platform":
        return obj.audit_log(None, chain="platform")
    return obj.audit_log(chain, chain=chain)


@audit_app.command("sink-status")
def audit_sink_status(
    ctx: typer.Context,
    chain: list[str] | None = typer.Option(
        None, "--chain", help="Check this chain only (repeatable)."
    ),
) -> None:
    """Report whether the off-VM copy of each audit chain is complete.

    A configured sink that is behind, divergent, or broken is reported and
    exits 1: the operator needs to know that the off-VM evidence is not a
    complete copy.
    """

    obj = get_context(ctx)
    if obj.sink is None or not obj.sink.configured:
        console.print("No off-VM sink is configured.")
        raise typer.Exit(code=1)
    states = [sink_chain_state(_local_chain(obj, name), obj.sink) for name in _chains(obj, chain)]
    known = {state.chain for state in states}
    sink_dir = obj.sink.root / "audit" if obj.sink.root is not None else None
    orphans: list[str] = []
    if sink_dir is not None and sink_dir.is_dir():
        for path in sorted(sink_dir.glob("*.jsonl")):
            if path.stem not in known:
                orphans.append(path.stem)
    if obj.json_output:
        console.print_json(
            json.dumps(
                {
                    "chains": [state.describe() for state in states],
                    "sink_only_chains": orphans,
                },
                sort_keys=True,
            )
        )
    else:
        table = Table(title="Off-VM audit sink")
        table.add_column("Chain")
        table.add_column("Local")
        table.add_column("Sink")
        table.add_column("State")
        table.add_column("Detail", overflow="fold")
        for state in states:
            badge = (
                "[haibox.ok]in sync[/haibox.ok]"
                if state.in_sync
                else f"[red]{escape(state.state)}[/red]"
            )
            table.add_row(
                escape(state.chain),
                str(state.local_entries),
                str(state.sink_entries),
                badge,
                escape(state.detail),
            )
        for name in orphans:
            table.add_row(escape(name), "0", "-", "[red]sink-only[/red]", "no local chain")
        console.print(table, crop=False)
    if orphans or any(not state.in_sync for state in states):
        raise typer.Exit(code=1)


@audit_app.command("sink-reconcile")
def audit_sink_reconcile(
    ctx: typer.Context,
    chain: list[str] | None = typer.Option(
        None, "--chain", help="Reconcile this chain only (repeatable)."
    ),
) -> None:
    """Append the local entries a behind sink is missing.

    Recovery only appends.  A corrupt, divergent, or ahead sink is refused and
    left untouched, because rewriting it would destroy evidence.
    """

    obj = get_context(ctx)
    if obj.sink is None or not obj.sink.configured:
        console.print("No off-VM sink is configured.")
        raise typer.Exit(code=1)
    appended: dict[str, int] = {}
    for name in _chains(obj, chain):
        count = reconcile_sink(_local_chain(obj, name), obj.sink)
        appended[name] = count
    obj.audit(
        "audit.sink_reconciled",
        data={"appended": dict(appended.items())},
    )
    if obj.json_output:
        console.print_json(json.dumps({"appended": appended}, sort_keys=True))
        return
    total = sum(appended.values())
    if not total:
        console.print("The off-VM sink is already complete.")
        return
    for name, count in appended.items():
        if count:
            console.print(f"Appended {count} missing entr{'y' if count == 1 else 'ies'} to {name}")


__all__ = ["audit_app", "evidence_app", "secret_app"]
