"""Evidence, secret, and audit commands."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.audit import AuditLog, reconcile_sink, sink_chain_state
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import HAIBOXError
from haibox.evidence import DEFAULT_SEARCH_BYTES, EvidenceStore
from haibox.exports import export_chain
from haibox.models import Engagement
from haibox.retention import PrunedEntry, gib, prune_evidence, stale_evidence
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
    command_id: str = typer.Option(
        "",
        "--command-id",
        help="Command log entry that produced this file, e.g. cmd-000004-deadbeef.",
    ),
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """Copy a file into the host-side evidence store."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved), sink=obj.sink, engagement=resolved)
    entry = store.add(source, note=note, tags=tag or [], command_id=command_id)
    obj.audit(
        "evidence.added",
        engagement=resolved,
        data={
            "id": entry.id,
            "sha256": entry.sha256,
            "size": entry.size,
            "command_id": entry.command_id,
        },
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
    table.add_column("Command")
    table.add_column("Note")
    for entry in entries:
        table.add_row(
            escape(entry.id),
            escape(entry.original_name),
            str(entry.size),
            escape(entry.added_at),
            escape(", ".join(entry.tags)),
            escape(entry.command_id or "-"),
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


@evidence_app.command("prune")
def evidence_prune(
    ctx: typer.Context,
    older_than: int = typer.Option(
        ..., "--older-than", min=1, help="Only evidence older than this many days."
    ),
    tag: list[str] | None = typer.Option(None, "--tag", help="Only entries with this tag."),
    apply: bool = typer.Option(
        False, "--apply", help="Delete the candidates; without it this is a dry run."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """Remove old evidence, or list what would be removed.

    The default is a dry run. A deletion is recorded in the audit chain with
    the evidence id, hash, and size, so the chain keeps a trace of what left.
    """

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved))
    candidates = stale_evidence(store, older_than_days=older_than, tags=tag)
    if not candidates:
        console.print(f"No evidence older than {older_than} day(s).")
        return
    total = sum(entry.size for entry in candidates)
    for entry in candidates:
        console.print(
            f"{escape(entry.id)}  {entry.added_at}  {entry.size} bytes  "
            f"{escape(entry.original_name)}"
        )
    console.print(f"{len(candidates)} file(s), {total} bytes, {gib(total):.2f} GiB")
    if not apply:
        obj.audit(
            "evidence.prune_previewed",
            engagement=resolved,
            data={
                "older_than_days": older_than,
                "tags": tag or [],
                "candidates": [entry.id for entry in candidates],
                "bytes": total,
            },
        )
        console.print("[haibox.muted]dry run: pass --apply to delete[/haibox.muted]")
        return
    if not yes:
        typer.confirm(f"Delete {len(candidates)} evidence file(s)?", abort=True)
    # Record the intent (ids, hashes, sizes) before anything is unlinked, so a
    # crash mid-prune still leaves a complete account of what was authorised.
    obj.audit(
        "evidence.prune_started",
        engagement=resolved,
        data={
            "older_than_days": older_than,
            "tags": tag or [],
            "entries": [
                {"id": entry.id, "sha256": entry.sha256, "size": entry.size}
                for entry in candidates
            ],
            "bytes": total,
        },
    )
    removed: list[PrunedEntry] = []
    failure: Exception | None = None
    try:
        prune_evidence(store, candidates, removed=removed)
    except (OSError, HAIBOXError) as exc:
        failure = exc
    # Record what actually left, even on a partial batch: the intent entry above
    # lists the whole plan, so the outcome has to distinguish plan from reality.
    obj.audit(
        "evidence.pruned" if failure is None else "evidence.prune_failed",
        engagement=resolved,
        data={
            "older_than_days": older_than,
            "tags": tag or [],
            "entries": [
                {"id": item.id, "sha256": item.sha256, "size": item.size}
                for item in removed
            ],
            "bytes": sum(item.size for item in removed),
            "error": str(failure) if failure is not None else "",
        },
    )
    console.print(f"Removed {len(removed)} evidence file(s)")
    if failure is not None:
        raise failure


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


def _audit_path(
    obj: AppContext, engagement_id: str | None
) -> tuple[Engagement | None, Path]:
    """The engagement (if any) and the on-disk path of its audit chain."""

    if engagement_id:
        engagement = EngagementManager(obj.paths).resolve(engagement_id)
        return engagement, obj.paths.engagement_audit_file(engagement.id)
    return None, obj.paths.platform_audit_file()


def _audit_log(obj: AppContext, engagement_id: str | None) -> AuditLog:
    """The audit chain of an engagement or of the platform.

    Built through ``AppContext.audit_log`` so the chain is vault- and
    sink-aware: a configured `haibox-vault` owns it instead of the operator
    account.
    """

    engagement, _ = _audit_path(obj, engagement_id)
    if engagement is None:
        return obj.audit_log(None)
    return obj.audit_log(engagement.id, chain=engagement.id)


@audit_app.command("verify")
def audit_verify(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Verify the engagement log instead of the platform log."
    ),
) -> None:
    """Verify the hash chain of an audit log."""

    obj = get_context(ctx)
    engagement, _path = _audit_path(obj, engagement_id)
    audit = _audit_log(obj, engagement_id)
    result = audit.verify()
    if not result.valid:
        console.print(f"[red]Audit log invalid:[/red] {result.error}")
        raise typer.Exit(code=1)
    console.print(f"Audit log valid ({result.entries} entries).")
    if engagement is None:
        return
    commands = CommandLog(obj.paths.commands_file(engagement.id)).verify(audit)
    if not commands.valid:
        console.print(f"[red]Command log invalid:[/red] {commands.error}")
        raise typer.Exit(code=1)
    console.print(
        f"Command log valid ({commands.entries} entries, linked to the audit chain)."
    )


@audit_app.command("commands")
def audit_commands(
    ctx: typer.Context,
    lines: int = typer.Option(20, "--lines", "-n", help="Number of entries."),
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Read this engagement instead of the current one."
    ),
) -> None:
    """Print recent command log entries (the argv is redacted)."""

    if lines < 1:
        raise typer.BadParameter("lines must be positive")
    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    entries = CommandLog(obj.paths.commands_file(resolved)).read(limit=lines)
    if not entries:
        console.print("No commands recorded.")
        return
    table = Table(title=f"Commands for {resolved}")
    table.add_column("ID", no_wrap=True)
    table.add_column("When")
    table.add_column("Class")
    table.add_column("Exit")
    table.add_column("ms")
    table.add_column("Command")
    for entry in entries:
        table.add_row(
            escape(str(entry.get("id", ""))),
            escape(str(entry.get("timestamp", ""))),
            escape(str(entry.get("action_class", ""))),
            escape(str(entry.get("exit_code"))),
            escape(str(entry.get("duration_ms"))),
            escape(" ".join(str(part) for part in entry.get("argv", []))),
        )
    console.print(table, crop=False)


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


def _write_export(path: Path, text: str) -> None:
    """Write an export file without following links or replacing a directory."""

    if path.is_symlink():
        raise HAIBOXError(f"export path must not be a symbolic link: {path}")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise HAIBOXError(f"export path must be a regular file: {path}")
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
                handle.truncate(0)
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
    except OSError as exc:
        raise HAIBOXError(f"cannot write audit export to {path}: {exc}") from exc


@audit_app.command("export")
def audit_export(
    ctx: typer.Context,
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Also write the export to this host file (mode 0600)."
    ),
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Export this engagement instead of the platform chain."
    ),
) -> None:
    """Stream a verified, redacted NDJSON event export for a SIEM.

    Both chains are verified on the same rows that are emitted; a broken or
    edited chain produces no output. Command rows are included for an
    engagement. The export is read-only and never touches a runner.
    """

    obj = get_context(ctx)
    engagement, _path = _audit_path(obj, engagement_id)
    source = engagement.id if engagement is not None else "platform"
    audit = _audit_log(obj, engagement.id if engagement else None)
    commands = (
        CommandLog(obj.paths.commands_file(engagement.id)) if engagement is not None else None
    )
    text = export_chain(audit, commands=commands, source=source)
    if output is not None:
        _write_export(output, text)
    obj.audit(
        "audit.exported",
        engagement=engagement.id if engagement else None,
        data={"source": source, "bytes": len(text.encode("utf-8"))},
    )
    typer.echo(text, nl=False)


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
