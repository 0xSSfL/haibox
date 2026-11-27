"""Host-side finding records for one engagement."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from enum import StrEnum
from pathlib import Path
from secrets import token_hex

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, field_validator

from haibox.errors import FindingsError
from haibox.utils.time import utc_now

_MAX_SEQUENCE = 999_999


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^finding-[0-9]{6}-[0-9a-f]{8}$", frozen=True)
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    description: str = ""
    status: FindingStatus = FindingStatus.OPEN
    evidence_ids: list[str] = Field(default_factory=list)
    command_id: str = ""
    recommendation: str = ""
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @field_validator("title")
    @classmethod
    def _validate_title(cls, title: str) -> str:
        if not title.strip() or title.splitlines() != [title]:
            raise ValueError("title must be non-empty and on a single line")
        return title


class _Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    next_sequence: int = Field(ge=1, le=_MAX_SEQUENCE + 1)
    entries: list[Finding]

    @field_validator("entries")
    @classmethod
    def _unique_ids(cls, entries: list[Finding]) -> list[Finding]:
        if len({entry.id for entry in entries}) != len(entries):
            raise ValueError("duplicate finding ids")
        return entries


class FindingStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.manifest_path = root / "findings.json"

    def _load(self) -> _Manifest:
        if self.root.is_symlink():
            raise FindingsError(f"findings directory must not be a symbolic link: {self.root}")
        try:
            fd = os.open(self.manifest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise FindingsError("findings manifest must be a regular file")
                with os.fdopen(fd, encoding="utf-8", closefd=False) as handle:
                    return _Manifest.model_validate_json(handle.read())
            finally:
                os.close(fd)
        except FileNotFoundError:
            return _Manifest(next_sequence=1, entries=[])
        except (OSError, ValueError) as exc:
            if self.manifest_path.is_symlink():
                raise FindingsError("findings manifest must not be a symbolic link") from exc
            raise FindingsError(f"cannot read findings manifest: {exc}") from exc

    @contextmanager
    def _edit(self) -> Iterator[_Manifest]:
        if self.root.is_symlink():
            raise FindingsError(f"findings directory must not be a symbolic link: {self.root}")
        try:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                # Lock the directory so replacing the manifest preserves the lock.
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield self._load()
            finally:
                os.close(fd)
        except OSError as exc:
            raise FindingsError(f"cannot write findings manifest: {exc}") from exc

    def _write(self, manifest: _Manifest) -> None:
        text = json.dumps(manifest.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        fd, name = tempfile.mkstemp(prefix=".findings-", suffix=".tmp", dir=self.root)
        temp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            temp.replace(self.manifest_path)
        finally:
            with suppress(OSError):
                temp.unlink(missing_ok=True)

    def add(
        self,
        title: str,
        *,
        severity: Severity | str,
        description: str = "",
        status: FindingStatus | str = FindingStatus.OPEN,
        evidence_ids: list[str] | None = None,
        command_id: str = "",
        recommendation: str = "",
    ) -> Finding:
        with self._edit() as manifest:
            if manifest.next_sequence > _MAX_SEQUENCE:
                raise FindingsError("finding id sequence exhausted")
            now = utc_now()
            try:
                entry = Finding.model_validate(
                    {
                        "id": f"finding-{manifest.next_sequence:06d}-{token_hex(4)}",
                        "title": title,
                        "severity": severity,
                        "description": description,
                        "status": status,
                        "evidence_ids": evidence_ids or [],
                        "command_id": command_id,
                        "recommendation": recommendation,
                        "created_at": now,
                        "updated_at": now,
                    }
                )
            except ValidationError as exc:
                raise FindingsError(f"invalid finding: {exc}") from exc
            manifest.next_sequence += 1
            manifest.entries.append(entry)
            self._write(manifest)
            return entry

    def list(
        self, severity: Severity | str | None = None, status: FindingStatus | str | None = None
    ) -> list[Finding]:
        return [
            entry
            for entry in self._load().entries
            if (severity is None or entry.severity == severity)
            and (status is None or entry.status == status)
        ]

    @staticmethod
    def _index(manifest: _Manifest, finding_id: str) -> int:
        for index, entry in enumerate(manifest.entries):
            if entry.id == finding_id:
                return index
        raise FindingsError(f"finding not found: {finding_id}")

    def get(self, finding_id: str) -> Finding:
        manifest = self._load()
        return manifest.entries[self._index(manifest, finding_id)]

    def update_status(self, finding_id: str, status: FindingStatus | str) -> Finding:
        try:
            new_status = FindingStatus(status)
        except ValueError as exc:
            raise FindingsError(f"invalid finding status: {status!r}") from exc
        with self._edit() as manifest:
            index = self._index(manifest, finding_id)
            entry = manifest.entries[index]
            if entry.status == new_status:
                return entry
            updated = entry.model_copy(update={"status": new_status, "updated_at": utc_now()})
            manifest.entries[index] = updated
            self._write(manifest)
            return updated

    def remove(self, finding_id: str) -> None:
        with self._edit() as manifest:
            del manifest.entries[self._index(manifest, finding_id)]
            self._write(manifest)
