"""Evidence, secret, and audit commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.audit import AuditLog
from haibox.cli.context import AppContext, get_context
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import HAIBOXError
from haibox.evidence import DEFAULT_SEARCH_BYTES, EvidenceStore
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
    store = EvidenceStore(obj.paths.evidence_dir(resolved))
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """List evidence entries, optionally filtered by tag."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved))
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """Search evidence metadata, optionally against file contents."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    store = EvidenceStore(obj.paths.evidence_dir(resolved))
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """Store a secret without printing it."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    value = typer.prompt("Secret value", hide_input=True, confirmation_prompt=True)
    SecretStore(obj.paths.secrets_file(resolved)).set(name, value)
    obj.audit("secret.set", engagement=resolved, data={"name": name})
    console.print(f"Stored secret [bold]{name}[/bold]")


@secret_app.command("list")
def secret_list(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
) -> None:
    """List secret names and timestamps; values are never printed."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    entries = SecretStore(obj.paths.secrets_file(resolved)).list()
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
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Engagement identifier."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Remove a secret."""

    obj = get_context(ctx)
    resolved = _engagement_id(obj, engagement_id)
    if not yes:
        typer.confirm(f"Remove secret {name!r}?", abort=True)
    SecretStore(obj.paths.secrets_file(resolved)).remove(name)
    obj.audit("secret.removed", engagement=resolved, data={"name": name})
    console.print(f"Removed secret [bold]{name}[/bold]")


def _audit_path(
    obj: AppContext, engagement_id: str | None
) -> tuple[Engagement | None, Path]:
    if engagement_id:
        engagement = EngagementManager(obj.paths).resolve(engagement_id)
        return engagement, obj.paths.engagement_audit_file(engagement.id)
    return None, obj.paths.logs_dir / "audit.jsonl"


@audit_app.command("verify")
def audit_verify(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(
        None, "--engagement", help="Verify the engagement log instead of the platform log."
    ),
) -> None:
    """Verify the hash chain of an audit log."""

    obj = get_context(ctx)
    engagement, path = _audit_path(obj, engagement_id)
    result = AuditLog(path).verify()
    if not result.valid:
        console.print(f"[red]Audit log invalid:[/red] {result.error}")
        raise typer.Exit(code=1)
    console.print(f"Audit log valid ({result.entries} entries).")
    if engagement is None:
        return
    commands = CommandLog(obj.paths.commands_file(engagement.id)).verify(AuditLog(path))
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
    _, path = _audit_path(obj, engagement_id)
    for entry in AuditLog(path).read(limit=lines):
        typer.echo(json.dumps(entry, sort_keys=True))


__all__ = ["audit_app", "evidence_app", "secret_app"]
