"""Host-side evidence store with SHA-256 manifests.

Evidence is copied out of the engagement workspace into a host-only directory,
made read-only, and recorded in a manifest.  The evidence directory is never
mounted into a container.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from secrets import token_hex
from typing import TYPE_CHECKING, Any

from haibox.errors import EvidenceError, SinkError
from haibox.utils.time import iso_now

if TYPE_CHECKING:  # pragma: no cover - import cycle guard
    from haibox.sink import Sink

_API_VERSION = "haibox/v1"
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
DEFAULT_SEARCH_BYTES = 1024 * 1024
MAX_SEARCH_BYTES = 64 * 1024 * 1024
_ID_RE = re.compile(r"^ev-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}-[0-9a-f]{6}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class EvidenceEntry:
    id: str
    original_name: str
    stored_name: str
    sha256: str
    size: int
    added_at: str
    note: str = ""
    tags: list[str] = field(default_factory=list)
    # The authorised command that produced this file, when the operator says
    # so.  Empty is a valid state; it means the provenance is unrecorded.
    command_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "original_name": self.original_name,
            "stored_name": self.stored_name,
            "sha256": self.sha256,
            "size": self.size,
            "added_at": self.added_at,
            "note": self.note,
            "tags": self.tags,
            "command_id": self.command_id,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EvidenceEntry:
        raw_tags = raw.get("tags", [])
        if not isinstance(raw_tags, list):
            raise EvidenceError("invalid evidence tags")
        try:
            return cls(
                id=str(raw["id"]),
                original_name=str(raw["original_name"]),
                stored_name=str(raw["stored_name"]),
                sha256=str(raw["sha256"]),
                size=int(raw["size"]),
                added_at=str(raw["added_at"]),
                note=str(raw.get("note", "")),
                tags=[str(tag) for tag in raw_tags],
                command_id=str(raw.get("command_id", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError("invalid evidence manifest entry") from exc


@dataclass(frozen=True)
class EvidenceVerification:
    valid: bool
    entries: int
    errors: list[str]


def _unlink_quietly(path: Path | None) -> None:
    """Unlink without masking the error that is already propagating."""

    if path is None:
        return
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _open_without_links(path: Path) -> int:
    """Open a regular file, refusing a symlinked component anywhere in the path.

    ``O_NOFOLLOW`` only covers the final component, so a replaced parent
    directory would still redirect an absolute open. Walking the path with
    ``openat`` from ``/`` pins every component, and ``O_NONBLOCK`` keeps a
    planted FIFO from blocking the host forever.
    """

    parts = Path(os.path.abspath(path)).parts  # noqa: PTH100
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open("/", directory_flags)
    except OSError as exc:
        raise EvidenceError(f"cannot open the filesystem root: {exc}") from exc
    try:
        for part in parts[1:-1]:
            next_fd = os.open(part, directory_flags | nofollow, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        leaf_flags = os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0)
        return os.open(parts[-1], leaf_flags, dir_fd=fd)
    except OSError as exc:
        raise EvidenceError(
            f"cannot open evidence source {path} without following a link: {exc}"
        ) from exc
    finally:
        os.close(fd)


class EvidenceStore:
    def __init__(
        self,
        root: Path,
        sink: Sink | None = None,
        engagement: str | None = None,
    ) -> None:
        self.root = root
        self.sink = sink
        self.engagement = engagement
        self.manifest_path = root / "manifest.json"

    def _ensure_root(self) -> None:
        if self.root.is_symlink():
            raise EvidenceError(f"evidence directory must not be a symbolic link: {self.root}")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            self.root.chmod(0o700)

    def _load(self) -> dict[str, Any]:
        if self.root.is_symlink():
            raise EvidenceError(f"evidence directory must not be a symbolic link: {self.root}")
        if self.manifest_path.is_symlink():
            raise EvidenceError("evidence manifest must not be a symbolic link")
        if not self.manifest_path.exists():
            return {"api_version": _API_VERSION, "entries": []}
        try:
            raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise EvidenceError(f"cannot read evidence manifest: {exc}") from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            raise EvidenceError("invalid evidence manifest")
        return raw

    def _write(self, payload: dict[str, Any]) -> None:
        self._ensure_root()
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        fd, temp_name = tempfile.mkstemp(
            prefix=".manifest-", suffix=".tmp", dir=str(self.root)
        )
        temp = Path(temp_name)
        try:
            # Set the mode on the temporary file: a failure after the rename
            # would otherwise leave a replaced manifest and a raised error.
            # Close the descriptor if the mode cannot be set, since fdopen has
            # not taken ownership yet.
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                os.close(fd)
                raise
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            temp.replace(self.manifest_path)
        except OSError as exc:
            temp.unlink(missing_ok=True)
            raise EvidenceError(f"cannot write evidence manifest: {exc}") from exc

    @contextlib.contextmanager
    def _locked_manifest(self) -> Iterator[dict[str, Any]]:
        """Yield the manifest payload while holding an exclusive store lock.

        The manifest is a read-modify-write document; serialising writers keeps
        two concurrent captures from dropping one of the new entries.
        """

        self._ensure_root()
        lock_path = self.root / ".manifest.lock"
        if lock_path.is_symlink():
            raise EvidenceError("evidence lock must not be a symbolic link")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise EvidenceError(f"cannot lock the evidence manifest: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield self._load()
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _entries(self) -> list[EvidenceEntry]:
        payload = self._load()
        entries: list[EvidenceEntry] = []
        for item in payload["entries"]:
            if not isinstance(item, dict):
                raise EvidenceError("invalid evidence manifest entry")
            entries.append(EvidenceEntry.from_dict(item))
        return entries

    def add(
        self,
        source: Path,
        *,
        note: str = "",
        tags: list[str] | None = None,
        command_id: str = "",
    ) -> EvidenceEntry:
        self._ensure_root()
        source = source.expanduser()
        # Validate the text of the path first, then open it component by
        # component: resolve()/is_file() describe a state that a workspace
        # writer can change before the open, and a replaced *parent* directory
        # would redirect an absolute open even with O_NOFOLLOW on the leaf.
        try:
            resolved = source.resolve(strict=True)
            absolute = Path(os.path.abspath(source))  # noqa: PTH100
        except OSError as exc:
            raise EvidenceError(f"cannot read evidence source {source}: {exc}") from exc
        if resolved != absolute:
            raise EvidenceError("evidence source path must not contain a symbolic link")
        try:
            resolved.relative_to(self.root.resolve())
        except ValueError:
            pass
        else:
            raise EvidenceError("source is already inside the evidence store")

        # Copy into a fresh temporary file first.  The hash, size, and final
        # name all describe the bytes that are actually stored, not a source
        # file that could change between hashing and copying.  ``os.replace``
        # also cannot be tricked into following a destination symlink.
        temp: Path | None = None
        try:
            source_fd = _open_without_links(resolved)
            try:
                info = os.fstat(source_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise EvidenceError(
                        f"evidence source is not a regular file: {source}"
                    )
                fd, temp_name = tempfile.mkstemp(
                    prefix=".evidence-", suffix=".tmp", dir=str(self.root)
                )
                temp = Path(temp_name)
                with os.fdopen(fd, "wb") as destination_handle, os.fdopen(
                    source_fd, "rb", closefd=False
                ) as handle:
                    shutil.copyfileobj(handle, destination_handle)
                    destination_handle.flush()
                    os.fsync(destination_handle.fileno())
            finally:
                os.close(source_fd)
            temp.chmod(0o400)
            digest = sha256_file(temp)
        except EvidenceError:
            if temp is not None:
                temp.unlink(missing_ok=True)
            raise
        except OSError as exc:
            if temp is not None:
                temp.unlink(missing_ok=True)
            raise EvidenceError(f"cannot copy evidence: {exc}") from exc
        if temp is None:
            raise EvidenceError("cannot copy evidence")
        return self._commit(
            temp,
            original_name=resolved.name,
            digest=digest,
            note=note,
            tags=tags,
            command_id=command_id,
        )

    def _commit(
        self,
        temp: Path,
        *,
        original_name: str,
        digest: str,
        note: str,
        tags: Sequence[str] | None,
        command_id: str,
    ) -> EvidenceEntry:
        """Move a fully written temporary file into the store and record it."""

        stamp = iso_now().replace("-", "").replace(":", "").replace(".", "")
        stamp = stamp[:15] + "Z"
        safe_name = _SAFE_NAME_RE.sub("_", original_name)[:80] or "evidence"

        # Load under an exclusive lock and before the move: two captures that
        # both read the manifest would otherwise overwrite each other's entry,
        # leaving a stored file unindexed. The destination name is allocated
        # *inside* the lock for the same reason: two writers that chose the same
        # name outside it would overwrite one stored file with the other.
        try:
            holder = self._locked_manifest()
        except BaseException:
            _unlink_quietly(temp)
            raise
        destination: Path | None = None
        with holder as payload:
            evidence_id = ""
            stored_name = ""
            for _ in range(5):
                evidence_id = f"ev-{stamp}-{digest[:8]}-{token_hex(3)}"
                stored_name = f"{evidence_id}-{safe_name}"
                candidate = self.root / stored_name
                if not candidate.exists() and not candidate.is_symlink():
                    destination = candidate
                    break
            if destination is None:
                _unlink_quietly(temp)
                raise EvidenceError("could not allocate a unique evidence id")
            committed = False
            try:
                temp.replace(destination)
                entry = EvidenceEntry(
                    id=evidence_id,
                    original_name=original_name,
                    stored_name=stored_name,
                    sha256=digest,
                    size=destination.stat().st_size,
                    added_at=iso_now(),
                    note=note,
                    tags=sorted(set(tags or [])),
                    command_id=command_id.strip(),
                )
                payload["entries"].append(entry.to_dict())
                self._write(payload)
                committed = True
            except BaseException as exc:
                # Catch everything, not just EvidenceError: a stored file that
                # no manifest lists is a silently unaccounted artefact, while a
                # missing file with a live entry is at least detectable.
                _unlink_quietly(temp)
                # Only roll back the stored file while the manifest does not
                # reference it: once that write succeeded, removing it would
                # delete a file a live entry describes.
                if not committed:
                    _unlink_quietly(destination)
                if isinstance(exc, OSError):
                    raise EvidenceError(f"cannot store evidence: {exc}") from exc
                raise
            # Ship after the manifest write: the local copy is authoritative,
            # and a sink failure is reported to the operator without undoing
            # an entry the manifest already records.
            self._ship(entry, destination)
        return entry

    def _ship(self, entry: EvidenceEntry, source: Path) -> None:
        """Copy the artifact into the off-VM sink, failing closed.

        The local copy stays authoritative.  When the sink is configured and
        the copy fails, the command reports it, because the operator must know
        that the artifact did not leave the workstation.
        """

        if self.sink is None or not self.sink.configured:
            return
        engagement = self.engagement or self.root.parent.name
        try:
            self.sink.store_evidence(engagement, entry.id, source)
        except SinkError as exc:
            raise EvidenceError(
                f"the evidence was stored in {source} but the off-VM sink copy failed: "
                f"{exc}"
            ) from exc

    def add_bytes(
        self,
        data: bytes,
        *,
        original_name: str,
        note: str = "",
        tags: Sequence[str] | None = None,
        command_id: str = "",
    ) -> EvidenceEntry:
        """Store bytes that were already read by the caller.

        Used when the source is untrusted and must not be reopened: the stored
        bytes are exactly the ones the caller inspected, so there is no second
        read of a path the runner can swap.
        """

        self._ensure_root()
        temp: Path | None = None
        try:
            fd, temp_name = tempfile.mkstemp(
                prefix=".evidence-", suffix=".tmp", dir=str(self.root)
            )
            temp = Path(temp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            temp.chmod(0o400)
        except OSError as exc:
            if temp is not None:
                temp.unlink(missing_ok=True)
            raise EvidenceError(f"cannot store evidence: {exc}") from exc
        if temp is None:
            raise EvidenceError("cannot store evidence")
        return self._commit(
            temp,
            original_name=original_name,
            digest=hashlib.sha256(data).hexdigest(),
            note=note,
            tags=tags,
            command_id=command_id,
        )

    def list(self) -> list[EvidenceEntry]:
        return self._entries()

    def search(
        self,
        query: str = "",
        tags: Sequence[str] | None = None,
        *,
        contents: bool = False,
        max_bytes: int = DEFAULT_SEARCH_BYTES,
    ) -> Sequence[EvidenceEntry]:
        """Filter entries by tags and a case-insensitive substring.

        By default the substring is matched against metadata (id, original
        name, note, tags) and the files are never opened.  ``contents`` also
        scans the stored bytes: without an index that means reading the files,
        so each one is capped at ``max_bytes`` and NUL bytes mark a binary file
        that is skipped.  A match in either place counts.
        """

        if not 1 <= max_bytes <= MAX_SEARCH_BYTES:
            raise EvidenceError(
                f"search byte cap must be between 1 and {MAX_SEARCH_BYTES}"
            )
        needle = query.strip().lower()
        required: set[str] = {str(item).strip().lower() for item in tags or () if item.strip()}
        matches: list[EvidenceEntry] = []
        for entry in self._entries():
            entry_tags: set[str] = {item.lower() for item in entry.tags}
            if required and not required <= entry_tags:
                continue
            if not needle:
                matches.append(entry)
                continue
            haystack = " ".join([entry.id, entry.original_name, entry.note, *entry.tags])
            if needle in haystack.lower():
                matches.append(entry)
                continue
            if contents and self._contains(entry, needle, max_bytes):
                matches.append(entry)
        return matches

    def _contains(self, entry: EvidenceEntry, needle: str, max_bytes: int) -> bool:
        try:
            with self.path_for(entry).open("rb") as handle:
                chunk = handle.read(max_bytes)
        except (OSError, EvidenceError):
            return False
        if b"\0" in chunk[:8192]:
            return False
        return needle in chunk.decode("utf-8", errors="replace").lower()

    def get(self, evidence_id: str) -> EvidenceEntry:
        for entry in self._entries():
            if entry.id == evidence_id:
                return entry
        raise EvidenceError(f"evidence not found: {evidence_id}")

    def path_for(self, entry: EvidenceEntry) -> Path:
        if self.root.is_symlink():
            raise EvidenceError(f"evidence directory must not be a symbolic link: {self.root}")
        stored = Path(entry.stored_name)
        if (
            not entry.stored_name
            or stored.is_absolute()
            or stored.name != entry.stored_name
            or ".." in stored.parts
        ):
            raise EvidenceError(f"invalid stored evidence name: {entry.stored_name!r}")
        return self.root / stored

    def verify(self) -> EvidenceVerification:
        errors: list[str] = []
        entries = self._entries()
        for entry in entries:
            if not _ID_RE.fullmatch(entry.id):
                errors.append(f"{entry.id}: invalid id")
            path = self.path_for(entry)
            if path.is_symlink():
                errors.append(f"{entry.id}: file is a symbolic link")
                continue
            if not path.exists():
                errors.append(f"{entry.id}: file is missing")
                continue
            try:
                mode = path.stat().st_mode & 0o777
                if mode & 0o222:
                    errors.append(f"{entry.id}: file is writable (mode {mode:o})")
                actual_size = path.stat().st_size
                if actual_size != entry.size:
                    errors.append(
                        f"{entry.id}: size mismatch ({actual_size} != {entry.size})"
                    )
                actual_hash = sha256_file(path)
                if actual_hash != entry.sha256:
                    errors.append(f"{entry.id}: SHA-256 mismatch")
            except OSError as exc:
                errors.append(f"{entry.id}: {exc}")
        return EvidenceVerification(valid=not errors, entries=len(entries), errors=errors)

    def remove(self, evidence_id: str) -> None:
        entry = self.get(evidence_id)
        path = self.path_for(entry)
        # The manifest is rewritten under the same lock as an add, so a capture
        # that is committing cannot re-add the entry this removal drops.
        with self._locked_manifest() as payload:
            payload["entries"] = [
                item for item in payload["entries"] if item.get("id") != evidence_id
            ]
            self._write(payload)
            # Drop the payload after the manifest no longer references it. A
            # failure here leaves a file nothing lists, which is recoverable;
            # the other order destroys evidence that a failed write can no
            # longer account for.
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                raise EvidenceError(
                    f"evidence {evidence_id} was removed from the manifest but its "
                    f"file could not be deleted: {exc}"
                ) from exc
