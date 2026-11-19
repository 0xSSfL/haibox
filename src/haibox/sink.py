"""The off-VM append-only sink for audit and evidence copies.

The sink is a directory that lives on another host or on another volume: a
network share, a removable disk, or a second machine that collects evidence.
Audit entries are appended to it and evidence artifacts are copied into it.
Nothing in the sink is ever rewritten, replaced, or deleted, so the copy
off the workstation stays append-only even if the operator's own data
directory is wiped.

When the sink is configured but unusable, the platform fails closed: the
command that triggered the copy reports the failure instead of pretending the
data left the machine.  The local copy stays authoritative and the error
message says so explicitly.

The sink copy is the same hash chain as the local one, and every append is
checked against the sink's current tail:

* an entry whose ``prev_hash``/``seq`` does not continue the sink chain is
  refused, so a sink that missed an entry cannot silently grow a broken chain;
* a duplicate delivery of an entry the sink already holds is accepted without
  writing it twice;
* a chain that is behind the local one is repaired by the explicit
  ``haibox audit sink-reconcile`` command, which appends only the missing
  suffix and refuses to touch a divergent or corrupt chain.

This keeps the append-only design: recovery only ever appends, and a sink that
cannot be repaired safely is reported for operator intervention instead of
being rewritten.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from haibox.errors import SinkError

if TYPE_CHECKING:  # pragma: no cover - import cycle guard
    from haibox.audit import AuditVerification

_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND
_CHAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class SinkStatus:
    path: Path | None
    configured: bool
    available: bool
    error: str | None = None

    def describe(self) -> dict[str, object]:
        return {
            "path": str(self.path) if self.path else None,
            "configured": self.configured,
            "available": self.available,
            "error": self.error,
        }


@dataclass(frozen=True)
class SinkChainState:
    """How the sink copy of one chain compares with the local chain."""

    chain: str
    local_entries: int
    sink_entries: int
    state: str
    detail: str = ""

    @property
    def in_sync(self) -> bool:
        return self.state == "in-sync"

    def describe(self) -> dict[str, object]:
        return {
            "chain": self.chain,
            "local_entries": self.local_entries,
            "sink_entries": self.sink_entries,
            "state": self.state,
            "detail": self.detail,
        }


class Sink:
    """Append-only copies of audit entries and evidence artifacts."""

    def __init__(self, root: Path | None, *, enabled: bool = True) -> None:
        self.root = root
        self.enabled = enabled

    @classmethod
    def from_settings(cls, settings: Any) -> Sink:
        if not settings.enabled or not settings.path:
            return cls(None)
        return cls(Path(settings.path))

    @property
    def configured(self) -> bool:
        return self.root is not None and self.enabled

    # ---------------------------------------------------------------- status

    def status(self) -> SinkStatus:
        if not self.configured:
            return SinkStatus(path=None, configured=False, available=False)
        assert self.root is not None
        if not self.root.is_dir():
            return SinkStatus(
                path=self.root,
                configured=True,
                available=False,
                error=f"the sink directory does not exist: {self.root}",
            )
        if not os.access(self.root, os.W_OK | os.X_OK):
            return SinkStatus(
                path=self.root,
                configured=True,
                available=False,
                error=f"the sink directory is not writable: {self.root}",
            )
        return SinkStatus(path=self.root, configured=True, available=True)

    def require(self) -> None:
        status = self.status()
        if status.configured and not status.available:
            raise SinkError(status.error or "the sink is not available")

    # ----------------------------------------------------------------- audit

    def audit_file(self, chain: str) -> Path:
        assert self.root is not None
        if not _CHAIN_RE.fullmatch(chain):
            raise SinkError(f"invalid audit chain name: {chain!r}")
        return self.root / "audit" / f"{chain}.jsonl"

    @contextlib.contextmanager
    def _chain_lock(self, chain: str) -> Iterator[None]:
        """Serialize appends to one sink chain across host processes."""

        assert self.root is not None
        lock_path = self.root / "audit" / f".{chain}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise SinkError(f"cannot open the sink lock file {lock_path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def read_audit(self, chain: str) -> list[dict[str, Any]]:
        """Read the sink copy of a chain, refusing a corrupt file."""

        target = self.audit_file(chain)
        if target.is_symlink():
            raise SinkError(f"the sink audit file must not be a symbolic link: {target}")
        if not target.exists():
            return []
        try:
            lines = target.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            raise SinkError(f"cannot read the sink audit file {target}: {exc}") from exc
        entries: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SinkError(f"the sink audit file {target} is corrupt: {exc}") from exc
            if not isinstance(entry, dict) or "hash" not in entry or "seq" not in entry:
                raise SinkError(f"the sink audit file {target} has an invalid entry")
            entries.append(entry)
        return entries

    def _tail_entry(self, chain: str) -> dict[str, Any] | None:
        """The last complete entry, read without parsing the whole chain.

        A torn trailing line (an interrupted append) is reported as corrupt
        rather than ignored: silently dropping it would hide evidence damage.
        """

        target = self.audit_file(chain)
        if target.is_symlink():
            raise SinkError(f"the sink audit file must not be a symbolic link: {target}")
        if not target.exists():
            return None
        try:
            with target.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size == 0:
                    return None
                window = min(size, 128 * 1024)
                handle.seek(size - window)
                data = handle.read()
        except OSError as exc:
            raise SinkError(f"cannot read the sink audit file {target}: {exc}") from exc
        lines = [line for line in data.splitlines() if line.strip()]
        if window < size and lines:
            # The first line is probably a fragment; the file has more before it.
            lines = lines[1:]
        if not lines:
            raise SinkError(f"the sink audit file {target} has an unreadable trailing region")
        try:
            entry = json.loads(lines[-1])
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SinkError(f"the sink audit file {target} is corrupt: {exc}") from exc
        if not isinstance(entry, dict) or "hash" not in entry or "seq" not in entry:
            raise SinkError(f"the sink audit file {target} has an invalid trailing entry")
        return entry

    def _holds(self, chain: str, digest: str) -> bool:
        """Whether the sink copy already contains this exact entry hash."""

        try:
            return any(str(entry.get("hash")) == digest for entry in self.read_audit(chain))
        except SinkError:
            return False

    def verify_audit(self, chain: str) -> AuditVerification:
        """Verify the sink copy as its own hash chain."""

        from haibox.audit import AuditLog  # local import: avoids a module cycle

        return AuditLog(self.audit_file(chain)).verify()

    def append_audit(
        self,
        entry: dict[str, Any],
        *,
        chain: str,
        expect_prev_hash: str | None = None,
        expect_seq: int | None = None,
    ) -> Path:
        """Append one audit entry, refusing to break the sink chain.

        ``expect_prev_hash``/``expect_seq`` bind the write to the local entry's
        position: when the sink is missing an entry, the local chain has moved
        on and the write is refused instead of appending a gap that would make
        the sink chain unverifiable.
        """

        if not self.configured:
            raise SinkError("no sink is configured")
        self.require()
        target = self.audit_file(chain)
        try:
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                target.parent.chmod(0o700)
        except OSError as exc:
            raise SinkError(f"cannot create the sink audit directory: {exc}") from exc
        with self._chain_lock(chain):
            tail = self._tail_entry(chain)
            if tail is not None and str(tail.get("hash")) == str(entry.get("hash")):
                # Duplicate delivery: the entry is already in the sink.
                return target
            if expect_prev_hash is not None:
                actual_prev = _GENESIS_HASH if tail is None else str(tail.get("hash"))
                if actual_prev != expect_prev_hash:
                    if self._holds(chain, str(entry.get("hash"))):
                        # Duplicate delivery of an earlier entry: a concurrent
                        # writer already appended it and the chain moved on.
                        return target
                    raise SinkError(
                        f"the off-VM chain {chain!r} does not continue into the local "
                        "entry; it is behind or divergent. Run "
                        "'haibox audit sink-reconcile' after checking the sink"
                    )
            if expect_seq is not None:
                actual_seq = 0 if tail is None else int(tail.get("seq", 0))
                if actual_seq + 1 != expect_seq:
                    if self._holds(chain, str(entry.get("hash"))):
                        return target
                    raise SinkError(
                        f"the off-VM chain {chain!r} is at entry {actual_seq}, not "
                        f"{expect_seq - 1}; run 'haibox audit sink-reconcile'"
                    )
            flags = _APPEND_FLAGS
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(target, flags, 0o600)
            except OSError as exc:
                raise SinkError(f"cannot open the sink audit file {target}: {exc}") from exc
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
                handle.flush()
                with contextlib.suppress(OSError):
                    os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            target.chmod(0o600)
        return target

    # -------------------------------------------------------------- evidence

    def evidence_dir(self, engagement: str) -> Path:
        assert self.root is not None
        # The engagement id reaches a path, so it is validated here as well as
        # at the caller: a store built by other code must not be able to walk
        # out of the sink with ``../``.
        if not _CHAIN_RE.fullmatch(engagement):
            raise SinkError(f"invalid engagement id for the sink: {engagement!r}")
        return self.root / "evidence" / engagement

    def store_evidence(self, engagement: str, entry_id: str, source: Path) -> Path:
        """Copy an evidence artifact into the sink, never overwriting."""

        if not self.configured:
            raise SinkError("no sink is configured")
        self.require()
        assert self.root is not None
        if not entry_id or "/" in entry_id or "\\" in entry_id or entry_id in (".", ".."):
            raise SinkError(f"invalid evidence id for the sink: {entry_id!r}")
        directory = self.evidence_dir(engagement)
        target = directory / entry_id
        try:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                directory.chmod(0o700)
            if target.exists():
                raise SinkError(f"the sink already holds {target}; refusing to overwrite")
            shutil.copyfile(source, target)
            target.chmod(0o400)
        except SinkError:
            raise
        except OSError as exc:
            raise SinkError(f"cannot copy {source} into the sink: {exc}") from exc
        return target


__all__ = ["Sink", "SinkChainState", "SinkStatus"]
