"""Append-only, hash-chained audit log.

Each engagement has its own log, and the platform has one for operations that
are not tied to an engagement.  Entries are JSON Lines.  The hash of each entry
covers the previous hash, so deleting or editing an entry breaks verification.

This is tamper-evident, not tamper-proof: an attacker with write access to the
host data directory can rewrite the whole chain.  The host-side log is still
useful because engagement containers never receive it.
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
from typing import TYPE_CHECKING, Any

from haibox.errors import AuditError, SinkError
from haibox.utils.redact import redact
from haibox.utils.time import iso_now

if TYPE_CHECKING:  # pragma: no cover - import cycle guard
    from haibox.sink import Sink, SinkChainState
    from haibox.vault import Vault

GENESIS_HASH = "0" * 64


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _hash_payload(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


@dataclass(frozen=True)
class AuditVerification:
    valid: bool
    entries: int
    last_hash: str
    error: str | None = None


class AuditLog:
    def __init__(
        self,
        path: Path,
        actor: str | None = None,
        vault: Vault | None = None,
        sink: Sink | None = None,
        chain: str = "platform",
    ) -> None:
        self.path = path
        self.actor = actor or getpass.getuser()
        self.vault = vault
        self.sink = sink
        self.chain = chain

    def _ensure_parent(self) -> None:
        if self.path.parent.is_symlink():
            raise AuditError(f"audit directory must not be a symbolic link: {self.path.parent}")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            self.path.parent.chmod(0o700)

    def _ship(self, payload: dict[str, Any]) -> None:
        """Copy the entry into the off-VM sink, failing closed.

        The local chain stays authoritative.  When the sink is configured and
        the copy fails, the command reports it: the operator must know that
        the entry did not leave the workstation.  The sink append is bound to
        the entry's position in the chain, so a sink that missed an earlier
        entry refuses the write instead of growing a broken chain.
        """

        if self.sink is None or not self.sink.configured:
            return
        try:
            self.sink.append_audit(
                payload,
                chain=self.chain,
                expect_prev_hash=str(payload.get("prev_hash")),
                expect_seq=int(payload.get("seq", 0)),
            )
        except SinkError as exc:
            raise AuditError(
                f"the audit entry was written to {self.path} but the off-VM sink copy failed: {exc}"
            ) from exc

    def _last_entry(self, handle: Any) -> dict[str, Any] | None:
        handle.seek(0)
        lines = [line for line in handle if line.strip()]
        if not lines:
            return None
        try:
            entry = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise AuditError(f"audit log {self.path} is corrupt: {exc}") from exc
        if not isinstance(entry, dict) or "hash" not in entry or "seq" not in entry:
            raise AuditError(f"audit log {self.path} has an invalid trailing entry")
        return entry

    def append(
        self,
        event: str,
        *,
        engagement: str | None = None,
        data: dict[str, Any] | None = None,
        actor: str | None = None,
    ) -> dict[str, Any]:
        if not event.strip():
            raise AuditError("audit event name must not be empty")
        self._ensure_parent()
        if self.vault is not None:
            self.vault.require_access(self.path)
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise AuditError(f"cannot open audit log {self.path}: {exc}") from exc
        with os.fdopen(fd, "a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                previous = self._last_entry(handle)
                try:
                    seq = 1 if previous is None else int(previous["seq"]) + 1
                except (TypeError, ValueError) as exc:
                    raise AuditError(f"audit log {self.path} has an invalid sequence") from exc
                prev_hash = GENESIS_HASH if previous is None else str(previous["hash"])
                payload: dict[str, Any] = {
                    "seq": seq,
                    "timestamp": iso_now(),
                    "event": event.strip(),
                    "actor": actor or self.actor,
                    "engagement": engagement,
                    "data": redact(data or {}),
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
                self._ship(payload)
                return payload
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def read(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is not None and limit < 0:
            raise AuditError("audit read limit must not be negative")
        if self.vault is not None and self.path.parent.is_dir():
            # Reading vault state is an access, so the same ownership and mode
            # check that guards writes guards reads.
            self.vault.require_access(self.path)
        if self.path.parent.is_symlink():
            raise AuditError(f"audit directory must not be a symbolic link: {self.path.parent}")
        if self.path.is_symlink():
            raise AuditError(f"audit log must not be a symbolic link: {self.path}")
        if not self.path.exists():
            return []
        try:
            # Iterate the file instead of str.splitlines(): the writer emits
            # literal Unicode, and splitlines() also breaks on U+2028/U+2029,
            # which would split a valid record in two.
            with self.path.open(encoding="utf-8", newline="\n") as handle:
                lines = list(handle)
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditError(f"cannot read audit log {self.path}: {exc}") from exc
        entries: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditError(f"audit log {self.path} is corrupt: {exc}") from exc
            if not isinstance(entry, dict):
                raise AuditError(f"audit log {self.path} contains a non-object entry")
            entries.append(entry)
        if limit is not None:
            return entries[-limit:] if limit else []
        return entries

    def verify(self, entries: list[dict[str, Any]] | None = None) -> AuditVerification:
        """Verify the chain, optionally over rows the caller already read.

        A caller that also *uses* the rows must pass the same list: verifying
        one read and consuming another lets a change between them supply
        unverified entries.
        """

        if entries is None:
            entries = self.read()
        previous = GENESIS_HASH
        for expected_seq, entry in enumerate(entries, start=1):
            if entry.get("seq") != expected_seq:
                return AuditVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has seq {entry.get('seq')!r}",
                )
            if entry.get("prev_hash") != previous:
                return AuditVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has a broken previous-hash link",
                )
            claimed = entry.get("hash")
            payload = {key: value for key, value in entry.items() if key != "hash"}
            if claimed != _hash_payload(payload):
                return AuditVerification(
                    valid=False,
                    entries=len(entries),
                    last_hash=previous,
                    error=f"entry {expected_seq} has an invalid hash",
                )
            previous = str(claimed)
        return AuditVerification(valid=True, entries=len(entries), last_hash=previous)


def audit_platform(
    paths: Any,
    event: str,
    *,
    data: dict[str, Any] | None = None,
    sink: Sink | None = None,
) -> dict[str, Any]:
    """Append to the platform-wide audit log."""

    from haibox.vault import Vault  # local import: avoids a module cycle

    return AuditLog(
        paths.platform_audit_file(),
        vault=Vault(paths),
        sink=sink,
        chain="platform",
    ).append(event, data=data)


def sink_chain_state(local: AuditLog, sink: Sink) -> SinkChainState:
    """Compare the local chain with its sink copy without changing either."""

    from haibox.sink import SinkChainState  # local import: avoids a module cycle

    entries = local.read()
    try:
        sink_entries = sink.read_audit(local.chain)
    except SinkError as exc:
        return SinkChainState(local.chain, len(entries), 0, "sink-unreadable", str(exc))
    if sink_entries:
        verification = sink.verify_audit(local.chain)
        if not verification.valid:
            return SinkChainState(
                local.chain,
                len(entries),
                len(sink_entries),
                "sink-broken",
                verification.error or "the sink chain does not verify",
            )
    if len(sink_entries) > len(entries):
        return SinkChainState(
            local.chain,
            len(entries),
            len(sink_entries),
            "sink-ahead",
            "the sink holds entries the local chain does not",
        )
    for index, sink_entry in enumerate(sink_entries):
        if str(sink_entry.get("hash")) != str(entries[index].get("hash")):
            return SinkChainState(
                local.chain,
                len(entries),
                len(sink_entries),
                "diverged",
                f"the chains disagree at entry {index + 1}",
            )
    if len(sink_entries) == len(entries):
        return SinkChainState(local.chain, len(entries), len(sink_entries), "in-sync")
    return SinkChainState(
        local.chain,
        len(entries),
        len(sink_entries),
        "sink-behind",
        f"{len(entries) - len(sink_entries)} local entr"
        f"{'y is' if len(entries) - len(sink_entries) == 1 else 'ies are'} not in the sink",
    )


def reconcile_sink(local: AuditLog, sink: Sink) -> int:
    """Append the local entries the sink is missing, and nothing else.

    Recovery only appends: a chain that is corrupt, ahead of the local one, or
    divergent is reported and left untouched, because rewriting it would
    destroy evidence.  Returns the number of entries appended.
    """

    if not sink.configured:
        raise AuditError("no off-VM sink is configured")
    verification = local.verify()
    if not verification.valid:
        raise AuditError(
            f"the local audit chain {local.path} does not verify: {verification.error}"
        )
    state = sink_chain_state(local, sink)
    if state.state in ("in-sync",):
        return 0
    if state.state != "sink-behind":
        raise AuditError(
            f"cannot reconcile chain {local.chain!r}: {state.state}: {state.detail}. "
            "The sink was left untouched; an operator has to decide which copy is "
            "authoritative"
        )
    entries = local.read()
    appended = 0
    for entry in entries[len(sink.read_audit(local.chain)) :]:
        sink.append_audit(
            entry,
            chain=local.chain,
            expect_prev_hash=str(entry.get("prev_hash")),
            expect_seq=int(entry.get("seq", 0)),
        )
        appended += 1
    return appended
