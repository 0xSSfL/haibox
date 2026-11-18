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
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from haibox.errors import SinkError

_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND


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
        return self.root / "audit" / f"{chain}.jsonl"

    def append_audit(self, entry: dict[str, Any], *, chain: str) -> Path:
        """Append one audit entry to the sink copy of a chain."""

        if not self.configured:
            raise SinkError("no sink is configured")
        self.require()
        assert self.root is not None
        target = self.audit_file(chain)
        try:
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                target.parent.chmod(0o700)
            flags = _APPEND_FLAGS
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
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
        return self.root / "evidence" / engagement

    def store_evidence(self, engagement: str, entry_id: str, source: Path) -> Path:
        """Copy an evidence artifact into the sink, never overwriting."""

        if not self.configured:
            raise SinkError("no sink is configured")
        self.require()
        assert self.root is not None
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
