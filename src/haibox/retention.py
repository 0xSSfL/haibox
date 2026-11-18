"""Workspace usage measurement and evidence retention.

Retention is deliberately small and honest:

* ``usage`` only *measures* disk use.  It does not enforce a quota, because a
  real quota needs a filesystem-level mechanism (XFS project quotas or Docker
  storage options) that this project does not configure on the host.
* ``prune`` is a dry run unless ``--apply`` is passed, and every deletion is
  recorded in the audit chain with the evidence id, hash, and size, so removing
  evidence leaves a trace instead of a silent hole.

Both operate on host-only data inside one engagement directory.  Nothing here
touches a runner, a network, or an image.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from haibox.errors import EvidenceError
from haibox.evidence import EvidenceEntry, EvidenceStore
from haibox.paths import Paths
from haibox.utils.time import parse_timestamp, utc_now


@dataclass(frozen=True)
class AreaUsage:
    name: str
    path: Path
    files: int
    bytes: int


@dataclass(frozen=True)
class UsageReport:
    areas: tuple[AreaUsage, ...]

    @property
    def files(self) -> int:
        return sum(area.files for area in self.areas)

    @property
    def bytes(self) -> int:
        return sum(area.bytes for area in self.areas)

    def as_dict(self) -> dict[str, object]:
        return {
            "files": self.files,
            "bytes": self.bytes,
            "areas": [
                {
                    "name": area.name,
                    "path": str(area.path),
                    "files": area.files,
                    "bytes": area.bytes,
                }
                for area in self.areas
            ],
        }


def _area(name: str, path: Path) -> AreaUsage:
    files = 0
    total = 0
    if path.is_dir():
        for candidate in path.rglob("*"):
            if candidate.is_file() and not candidate.is_symlink():
                try:
                    total += candidate.stat().st_size
                except OSError:
                    continue
                files += 1
    elif path.is_file():
        try:
            total = path.stat().st_size
        except OSError:
            total = 0
        files = 1
    return AreaUsage(name=name, path=path, files=files, bytes=total)


def usage(paths: Paths, engagement_id: str) -> UsageReport:
    """Measure the host-side footprint of one engagement."""

    return UsageReport(
        areas=(
            _area("workspace", paths.workspace_dir(engagement_id)),
            _area("evidence", paths.evidence_dir(engagement_id)),
            _area("reports", paths.reports_dir(engagement_id)),
            _area("audit log", paths.engagement_audit_file(engagement_id)),
            _area("command log", paths.commands_file(engagement_id)),
        )
    )


def gib(value: int) -> float:
    """Render a byte count as GiB, for a limit comparison."""

    return value / (1024**3)


def stale_evidence(
    store: EvidenceStore,
    *,
    older_than_days: int,
    tags: list[str] | None = None,
    now: datetime | None = None,
) -> list[EvidenceEntry]:
    """Return evidence entries older than the cutoff, oldest first."""

    if older_than_days < 1:
        raise EvidenceError("older_than_days must be at least 1")
    moment = now or utc_now()
    cutoff = moment - timedelta(days=older_than_days)
    wanted = {tag.strip() for tag in (tags or []) if tag.strip()}
    stale: list[EvidenceEntry] = []
    for entry in store.list():
        if wanted and not wanted.issubset(set(entry.tags)):
            continue
        try:
            added = parse_timestamp(entry.added_at)
        except ValueError:
            # An unparseable timestamp is not a licence to delete evidence.
            continue
        if added <= cutoff:
            stale.append(entry)
    return sorted(stale, key=lambda entry: entry.added_at)


@dataclass(frozen=True)
class PrunedEntry:
    id: str
    sha256: str
    size: int


def prune_evidence(
    store: EvidenceStore, entries: list[EvidenceEntry]
) -> list[PrunedEntry]:
    """Remove the given evidence entries, returning what was deleted."""

    removed: list[PrunedEntry] = []
    for entry in entries:
        store.remove(entry.id)
        removed.append(PrunedEntry(id=entry.id, sha256=entry.sha256, size=entry.size))
    return removed
