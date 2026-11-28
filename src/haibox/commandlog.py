"""Append-only command log, chained into the engagement audit log.

The evidence manifest proves that a file existed; it does not prove which
authorised command produced it.  Every command the platform runs is therefore
recorded twice:

* one JSON-line entry here with the argv (redacted), the declared action
  class, the scope decision, the exit code, and the duration;
* one ``command.executed`` audit entry whose payload carries this entry's
  ``id`` and ``hash``.

Both files are individually hash-chained, and the audit payload names the
command hash, so editing either side breaks a link that ``verify`` checks.
The direction is audit -> command, which avoids the circular dependency of
storing the audit hash inside the command entry it describes.

The file is host-only data: it lives beside ``audit.jsonl`` and is never
mounted into a runner.  Like the audit log it is tamper-evident, not
tamper-proof.
"""

from __future__ import annotations

import contextlib
import fcntl
import getpass
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from haibox.audit import AuditLog, AuditVerification
from haibox.errors import AuditError
from haibox.utils.redact import redact, redact_args
from haibox.utils.time import iso_now

GENESIS_HASH = "0" * 64
COMMAND_EVENT = "command.executed"


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _hash_payload(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


@dataclass(frozen=True)
class CommandEntry:
    id: str
    seq: int
    timestamp: str
    engagement: str
    container: str
    action_class: str
    argv: tuple[str, ...]
    scope_decision: dict[str, Any]
    exit_code: int | None
    duration_ms: int | None
    evidence_ids: tuple[str, ...]
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class CommandLogVerification:
    valid: bool
    entries: int
    last_hash: str
    error: str | None = None
    audit_linked: bool = True


class CommandLog:
    def __init__(self, path: Path, actor: str | None = None) -> None:
        self.path = path
        self.actor = actor or getpass.getuser()

    def _ensure_parent(self) -> None:
        if self.path.parent.is_symlink():
            raise AuditError(
                f"command log directory must not be a symbolic link: {self.path.parent}"
            )
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            self.path.parent.chmod(0o700)

    def _last_entry(self, handle: Any) -> dict[str, Any] | None:
        handle.seek(0)
        lines = [line for line in handle if line.strip()]
        if not lines:
            return None
        try:
            entry = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise AuditError(f"command log {self.path} is corrupt: {exc}") from exc
        if not isinstance(entry, dict) or "hash" not in entry or "seq" not in entry:
            raise AuditError(f"command log {self.path} has an invalid trailing entry")
        return entry

    def append(
        self,
        *,
        engagement: str,
        container: str,
        argv: list[str] | tuple[str, ...],
        action_class: str,
        scope_decision: dict[str, Any] | None = None,
        exit_code: int | None = None,
        duration_ms: int | None = None,
        evidence_ids: list[str] | tuple[str, ...] = (),
    ) -> CommandEntry:
        self._ensure_parent()
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise AuditError(f"cannot open command log {self.path}: {exc}") from exc
        with os.fdopen(fd, "a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                previous = self._last_entry(handle)
                try:
                    seq = 1 if previous is None else int(previous["seq"]) + 1
                except (TypeError, ValueError) as exc:
                    raise AuditError(
                        f"command log {self.path} has an invalid sequence"
                    ) from exc
                prev_hash = GENESIS_HASH if previous is None else str(previous["hash"])
                payload: dict[str, Any] = {
                    "seq": seq,
                    "id": f"cmd-{seq:06d}-{prev_hash[:8]}",
                    "timestamp": iso_now(),
                    "engagement": engagement,
                    "container": container,
                    "action_class": action_class,
                    "argv": redact_args(argv),
                    "scope_decision": redact(scope_decision or {}),
                    "exit_code": exit_code,
                    "duration_ms": duration_ms,
                    "evidence_ids": sorted(set(evidence_ids)),
                    "prev_hash": prev_hash,
                }
                payload["hash"] = _hash_payload(payload)
                handle.seek(0, 2)
                handle.write(json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n")
                handle.flush()
                with contextlib.suppress(OSError):
                    os.fsync(handle.fileno())
                with contextlib.suppress(OSError):
                    self.path.chmod(0o600)
                return CommandEntry(
                    id=str(payload["id"]),
                    seq=seq,
                    timestamp=str(payload["timestamp"]),
                    engagement=engagement,
                    container=container,
                    action_class=action_class,
                    argv=tuple(payload["argv"]),
                    scope_decision=dict(payload["scope_decision"]),
                    exit_code=exit_code,
                    duration_ms=duration_ms,
                    evidence_ids=tuple(payload["evidence_ids"]),
                    prev_hash=prev_hash,
                    hash=str(payload["hash"]),
                )
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def read(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is not None and limit < 0:
            raise AuditError("command log read limit must not be negative")
        if self.path.is_symlink():
            raise AuditError(f"command log must not be a symbolic link: {self.path}")
        if not self.path.exists():
            return []
        try:
            # Iterate the file instead of str.splitlines(): the writer emits
            # literal Unicode, and splitlines() also breaks on U+2028/U+2029,
            # which would split a valid record in two.
            with self.path.open(encoding="utf-8", newline="\n") as handle:
                lines = list(handle)
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditError(f"cannot read command log {self.path}: {exc}") from exc
        entries: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditError(f"command log {self.path} is corrupt: {exc}") from exc
            if not isinstance(entry, dict):
                raise AuditError(f"command log {self.path} contains a non-object entry")
            entries.append(entry)
        if limit is not None:
            return entries[-limit:] if limit else []
        return entries

    def verify(
        self,
        audit: AuditLog | None = None,
        *,
        audit_entries: list[dict[str, Any]] | None = None,
    ) -> CommandLogVerification:
        """Verify the log's own chain and, when given, its audit back-links.

        Callers that also consume the audit rows should pass the same rows they
        verified: reading twice lets a change between the reads supply
        unverified back-links.
        """

        entries = self.read()
        previous = GENESIS_HASH
        for expected_seq, entry in enumerate(entries, start=1):
            if entry.get("seq") != expected_seq:
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has seq {entry.get('seq')!r}",
                )
            if entry.get("prev_hash") != previous:
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has a broken previous-hash link",
                )
            claimed = entry.get("hash")
            payload = {key: value for key, value in entry.items() if key != "hash"}
            if claimed != _hash_payload(payload):
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has an invalid hash",
                )
            previous = str(claimed)
        result = CommandLogVerification(valid=True, entries=len(entries), last_hash=previous)
        if audit is None:
            return result

        # The back-links are evidence only if the chain carrying them is
        # intact: a re-hashed audit log could otherwise vouch for a rewritten
        # command log entry by entry.
        # One read for both the verdict and the back-links.
        def _links() -> list[dict[str, Any]]:
            return audit.read() if audit_entries is None else audit_entries

        try:
            links = _links()
        except AuditError as exc:
            audit_state = AuditVerification(
                valid=False, entries=0, last_hash=GENESIS_HASH, error=str(exc)
            )
            links = []
        else:
            audit_state = audit.verify(links)
        if not audit_state.valid:
            return CommandLogVerification(
                valid=False,
                entries=len(entries),
                last_hash=previous,
                error=f"the audit chain is broken: {audit_state.error}",
                audit_linked=False,
            )

        by_id = {str(entry.get("id")): entry for entry in entries}
        recorded: dict[str, int] = {}
        for audit_entry in links:
            if audit_entry.get("event") != COMMAND_EVENT:
                continue
            data = audit_entry.get("data")
            if not isinstance(data, dict):
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"audit seq {audit_entry.get('seq')} has a malformed command payload",
                    audit_linked=False,
                )
            command_hash = str(data.get("command_hash", ""))
            command_id = str(data.get("command_id", ""))
            if not command_hash and not command_id:
                # Rows written before the command log existed carry only the
                # container and the argv; they are history, not a broken link.
                # Require that shape, so a row that lost its link fields (an edit
                # or a truncated write) is reported instead of skipped.
                legacy = (
                    set(data) == {"container", "command"}
                    and isinstance(data.get("container"), str)
                    and isinstance(data.get("command"), list)
                )
                if legacy:
                    continue
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=(
                        f"audit seq {audit_entry.get('seq')} has no command link "
                        "and is not a legacy row"
                    ),
                    audit_linked=False,
                )
            linked = by_id.get(command_id)
            # The hash alone is not the link: an audit entry could carry a correct
            # hash next to the wrong id, sequence, or engagement, and the report
            # would then attribute activity to a command it does not describe.
            if linked is None or str(linked.get("hash")) != command_hash:
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=(
                        f"audit seq {audit_entry.get('seq')} references "
                        f"{command_id or 'no command id'}, which does not match its hash"
                    ),
                    audit_linked=False,
                )
            if data.get("command_seq") is not None and data.get("command_seq") != linked.get(
                "seq"
            ):
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=(
                        f"audit seq {audit_entry.get('seq')} records sequence "
                        f"{data.get('command_seq')!r} for {command_id}, but the log says "
                        f"{linked.get('seq')!r}"
                    ),
                    audit_linked=False,
                )
            if audit_entry.get("engagement") != linked.get("engagement"):
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=(
                        f"audit seq {audit_entry.get('seq')} and {command_id} disagree "
                        "about the engagement"
                    ),
                    audit_linked=False,
                )
            recorded[command_hash] = recorded.get(command_hash, 0) + 1
        for entry in entries:
            seen = recorded.get(str(entry.get("hash")), 0)
            if seen != 1:
                return CommandLogVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=(
                        f"command {entry.get('id')} is referenced {seen} time(s) in the "
                        "audit log; expected exactly one"
                    ),
                    audit_linked=False,
                )
        if len(recorded) != len(entries):
            return CommandLogVerification(
                valid=False,
                entries=len(entries),
                last_hash=previous,
                error="the audit log references a command that is not in this log",
                audit_linked=False,
            )
        return result
