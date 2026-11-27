"""Portable engagement archives.

An archive is a gzip-compressed tar carrying a ``manifest.json`` member that
records every other member's path, size, mode, and SHA-256, plus the head of
the engagement audit chain.  Import verifies the manifest, the checksums, and
the chain before a single byte reaches the engagement directory, so a truncated
or edited archive fails closed instead of producing a half-restored engagement.

Secrets are host-only data.  They are excluded unless the caller opts in, and
the manifest records the choice.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from haibox.audit import AuditLog
from haibox.errors import ArchiveError, EngagementError, ScopeError
from haibox.paths import Paths, validate_engagement_id
from haibox.scope import Scope, compute_scope_hash, load_scope, validate_scope
from haibox.sink import Sink
from haibox.utils.time import iso_now
from haibox.vault import Vault
from haibox.version import __version__

ARCHIVE_API_VERSION = "haibox-archive/v1"
MANIFEST_NAME = "manifest.json"
_REQUIRED_MEMBERS = ("engagement.yaml", "scope.json")

# Directories that are archived.  Anything else in the engagement directory
# (including a stale temporary file) is left behind on purpose.
_INCLUDED_DIRS = ("workspace", "evidence", "reports")
_INCLUDED_FILES = (
    "engagement.yaml",
    "scope.json",
    "audit.jsonl",
    "commands.jsonl",
    "findings.json",
)


@dataclass(frozen=True)
class ArchiveManifest:
    api_version: str
    engagement_id: str
    engagement_name: str
    exported_at: str
    haibox_version: str
    includes_secrets: bool
    audit_entries: int
    audit_last_hash: str
    files: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ArchiveReport:
    engagement_id: str
    path: Path
    files: int
    size: int
    sha256: str
    includes_secrets: bool


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_stream(handle: Any) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(value: str) -> str:
    """Reject member paths that could escape the engagement directory."""

    if not value or value.startswith("/") or "\\" in value:
        raise ArchiveError(f"unsafe archive member path: {value!r}")
    pure = PurePosixPath(value)
    if pure.as_posix() != value:
        raise ArchiveError(f"archive member path is not normalised: {value!r}")
    if ".." in pure.parts or "." in pure.parts:
        raise ArchiveError(f"archive member path escapes the directory: {value!r}")
    return value


def _mode(value: Any) -> int:
    """Coerce a stored mode, defaulting to 0600 for anything unusable."""

    try:
        mode = int(value)
    except (TypeError, ValueError):
        return 0o600
    return mode & 0o777 if mode else 0o600


def _collect(root: Path, *, include_secrets: bool) -> list[tuple[str, Path]]:
    """Return ``(member name, source path)`` pairs in a stable order."""

    if root.is_symlink():
        raise ArchiveError(f"engagement directory must not be a symbolic link: {root}")
    if not root.is_dir():
        raise EngagementError(f"engagement not found: {root.name}")

    members: list[tuple[str, Path]] = []
    for name in _INCLUDED_FILES:
        path = root / name
        if path.is_symlink():
            raise ArchiveError(f"archive member must not be a symbolic link: {name}")
        if path.is_file():
            members.append((name, path))
    if include_secrets:
        path = root / "secrets.json"
        if path.is_symlink():
            raise ArchiveError("secrets.json must not be a symbolic link")
        if path.is_file():
            members.append(("secrets.json", path))

    for directory in _INCLUDED_DIRS:
        base = root / directory
        if base.is_symlink():
            raise ArchiveError(f"{directory} must not be a symbolic link")
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise ArchiveError(f"archive member must not be a symbolic link: {relative}")
            if path.is_dir():
                continue
            if not path.is_file():
                raise ArchiveError(f"archive member is not a regular file: {relative}")
            members.append((_safe_relative(relative), path))
    return members


def export_engagement(
    paths: Paths,
    engagement_id: str,
    *,
    destination: Path | None = None,
    include_secrets: bool = False,
) -> ArchiveReport:
    """Write an engagement archive and return its report."""

    root = paths.engagement_dir(engagement_id)
    if not (root / "engagement.yaml").is_file():
        raise EngagementError(f"engagement not found: {engagement_id}")
    raw = yaml.safe_load((root / "engagement.yaml").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise EngagementError(f"invalid engagement file for {engagement_id}")
    name = str(raw.get("name", engagement_id))
    status = str(raw.get("status", "active"))

    audit_path = paths.engagement_audit_file(engagement_id)
    log = AuditLog(audit_path, vault=Vault(paths), chain=engagement_id)
    verification = log.verify() if log.read() else None
    audit_entries = verification.entries if verification else 0
    audit_last_hash = verification.last_hash if verification else "0" * 64

    members = _collect(root, include_secrets=include_secrets)
    if not any(name == "engagement.yaml" for name, _ in members):
        raise ArchiveError("engagement file is not readable")
    # A vault-backed engagement stores its canonical audit chain outside the
    # engagement directory. Include it explicitly so the archive is
    # self-contained and verifiable.
    if (
        "audit.jsonl" not in {name for name, _ in members}
        and audit_path.is_file()
        and not audit_path.is_symlink()
    ):
        members.append(("audit.jsonl", audit_path))
        members.sort(key=lambda item: item[0])

    manifest: dict[str, Any] = {
        "api_version": ARCHIVE_API_VERSION,
        "engagement_id": engagement_id,
        "engagement_name": name,
        "engagement_status": status,
        "exported_at": iso_now(),
        "haibox_version": __version__,
        "includes_secrets": include_secrets,
        "audit": {"entries": audit_entries, "last_hash": audit_last_hash},
        "files": [],
    }

    paths.archives_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = destination or (
        paths.archives_dir / f"{engagement_id}-{iso_now().replace(':', '')}.tar.gz"
    )
    target = target.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, temp_name = tempfile.mkstemp(prefix=".archive-", suffix=".tar.gz", dir=target.parent)
    temp = Path(temp_name)
    try:
        with (
            os.fdopen(fd, "wb") as handle,
            tarfile.open(fileobj=handle, mode="w:gz", format=tarfile.PAX_FORMAT) as tar,
        ):
            # The manifest is written last because it records the digests of
            # the members that precede it.
            manifest_tar = tarfile.TarInfo(MANIFEST_NAME)
            for member_name, source in members:
                info = tar.gettarinfo(str(source), arcname=member_name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                # Preserve the mode: evidence is stored read-only (0400) and a
                # restore that made it writable again would fail verification.
                mode = source.stat().st_mode & 0o777 or 0o600
                info.mode = mode
                with source.open("rb") as source_handle:
                    tar.addfile(info, source_handle)
                manifest["files"].append(
                    {
                        "path": member_name,
                        "size": info.size,
                        "mode": mode,
                        "sha256": _sha256_file(source),
                    }
                )
            manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
            manifest_tar.size = len(manifest_bytes)
            manifest_tar.mode = 0o600
            manifest_tar.uid = manifest_tar.gid = 0
            manifest_tar.uname = manifest_tar.gname = ""
            tar.addfile(manifest_tar, io.BytesIO(manifest_bytes))
        temp.chmod(0o600)
        temp.replace(target)
    except OSError as exc:
        temp.unlink(missing_ok=True)
        raise ArchiveError(f"cannot write archive {target}: {exc}") from exc
    except Exception:
        temp.unlink(missing_ok=True)
        raise

    size = sum(int(item["size"]) for item in manifest["files"])
    return ArchiveReport(
        engagement_id=engagement_id,
        path=target,
        files=len(manifest["files"]),
        size=size,
        sha256=_sha256_file(target),
        includes_secrets=include_secrets,
    )


def _load_manifest(archive: Path) -> tuple[ArchiveManifest, tarfile.TarFile]:
    try:
        # The caller owns the handle so it can read every member in one pass.
        tar = tarfile.open(archive, mode="r:gz")  # noqa: SIM115
    except (OSError, tarfile.TarError) as exc:
        raise ArchiveError(f"cannot open archive {archive}: {exc}") from exc
    try:
        member = tar.getmember(MANIFEST_NAME)
    except KeyError as exc:
        tar.close()
        raise ArchiveError(f"archive {archive} has no {MANIFEST_NAME}") from exc
    handle = tar.extractfile(member)
    if handle is None:
        tar.close()
        raise ArchiveError(f"archive {archive} has an unreadable manifest")
    try:
        raw = json.loads(handle.read().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        tar.close()
        raise ArchiveError(f"archive manifest is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        tar.close()
        raise ArchiveError("archive manifest must be a JSON object")
    if raw.get("api_version") != ARCHIVE_API_VERSION:
        tar.close()
        raise ArchiveError(
            f"unsupported archive version {raw.get('api_version')!r}; "
            f"expected {ARCHIVE_API_VERSION}"
        )
    try:
        engagement_id = validate_engagement_id(str(raw.get("engagement_id", "")))
    except EngagementError as exc:
        tar.close()
        raise ArchiveError(str(exc)) from exc
    files_raw = raw.get("files")
    if not isinstance(files_raw, list):
        tar.close()
        raise ArchiveError("archive manifest has no file list")
    files: list[dict[str, Any]] = []
    for item in files_raw:
        if not isinstance(item, dict):
            tar.close()
            raise ArchiveError("archive manifest has an invalid file entry")
        path = _safe_relative(str(item.get("path", "")))
        files.append(
            {
                "path": path,
                "size": int(item.get("size", -1)),
                "mode": _mode(item.get("mode")),
                "sha256": str(item.get("sha256", "")),
            }
        )
    audit_raw = raw.get("audit")
    audit: dict[str, Any] = audit_raw if isinstance(audit_raw, dict) else {}
    manifest = ArchiveManifest(
        api_version=ARCHIVE_API_VERSION,
        engagement_id=engagement_id,
        engagement_name=str(raw.get("engagement_name", engagement_id)),
        exported_at=str(raw.get("exported_at", "")),
        haibox_version=str(raw.get("haibox_version", "")),
        includes_secrets=bool(raw.get("includes_secrets", False)),
        audit_entries=int(audit.get("entries", 0)),
        audit_last_hash=str(audit.get("last_hash", "")),
        files=tuple(files),
    )
    return manifest, tar


# Events that record the scope an engagement is bound to.  The newest one for
# the archived id is the attestation an import relies on.
_SCOPE_EVENTS = ("engagement.created", "engagement.scope_changed")


def _archived_scope_attestation(directory: Path, engagement_id: str) -> str:
    """Return the scope hash the archived audit chain attested, if any.

    Verify cannot rely on the archived snapshot alone: a snapshot and the scope
    file inside the same archive can be edited together, and the manifest that
    would notice is part of the archive too. The archived chain is the only
    part that is hash-linked, so the frozen hash has to appear in it for the
    engagement it belongs to, and it has to describe the scope file next to it.
    """

    try:
        engagement = yaml.safe_load((directory / "engagement.yaml").read_text("utf-8"))
        scope_payload = json.loads((directory / "scope.json").read_text("utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ArchiveError(f"cannot read the archived engagement: {exc}") from exc
    if not isinstance(engagement, dict):
        raise ArchiveError("archived engagement.yaml is not an object")
    snapshot_hash = str(engagement.get("scope_hash") or "")
    if not snapshot_hash:
        # Exports made before the scope binding existed carry no frozen hash.
        # They import unbound, which fails closed: no runner can start until an
        # operator binds a scope for the restored engagement.
        return ""
    try:
        scope = Scope.model_validate(scope_payload)
    except ValueError as exc:
        raise ArchiveError(f"archived scope.json is invalid: {exc}") from exc
    if compute_scope_hash(scope) != snapshot_hash:
        raise ArchiveError(
            "the archived scope does not match the hash frozen in engagement.yaml"
        )
    log_path = directory / "audit.jsonl"
    if not log_path.is_file():
        raise ArchiveError("the archive has no audit chain to attest its scope")
    log = AuditLog(log_path)
    verification = log.verify()
    if not verification.valid:
        raise ArchiveError(f"archive audit chain is broken: {verification.error}")
    recorded = ""
    for entry in log.read():
        if entry.get("event") in _SCOPE_EVENTS and entry.get("engagement") == engagement_id:
            data = entry.get("data")
            if isinstance(data, dict):
                recorded = str(data.get("scope_hash") or "")
    if recorded != snapshot_hash:
        raise ArchiveError(
            "the archived audit chain does not attest the scope in this archive"
        )
    return snapshot_hash


def verify_archive(archive: Path) -> ArchiveManifest:
    """Verify the manifest, every checksum, and the audit chain."""

    archive = archive.expanduser()
    if archive.is_symlink():
        raise ArchiveError(f"archive must not be a symbolic link: {archive}")
    if not archive.is_file():
        raise ArchiveError(f"archive not found: {archive}")
    manifest, tar = _load_manifest(archive)
    try:
        listed = {item["path"] for item in manifest.files}
        for required in _REQUIRED_MEMBERS:
            if required not in listed:
                raise ArchiveError(f"archive is missing {required}")
        for item in manifest.files:
            path = item["path"]
            try:
                member = tar.getmember(path)
            except KeyError as exc:
                raise ArchiveError(f"archive is missing member {path}") from exc
            handle = tar.extractfile(member)
            if handle is None:
                raise ArchiveError(f"archive member {path} is not a regular file")
            digest = _sha256_stream(handle)
            if digest != item["sha256"]:
                raise ArchiveError(f"archive member {path} failed its SHA-256 check")
            if member.size != item["size"]:
                raise ArchiveError(f"archive member {path} has an unexpected size")
        with tempfile.TemporaryDirectory(prefix="haibox-verify-") as temp_dir:
            log_path = Path(temp_dir) / "audit.jsonl"
            if manifest.audit_entries:
                audit_handle = tar.extractfile("audit.jsonl")
                if audit_handle is None:
                    raise ArchiveError("archive is missing its audit log")
                log_path.write_bytes(audit_handle.read())
            # Compile the scope here, not only on the import path, so that
            # ``import --check`` reports what a real import would do instead of
            # approving an archive the import then rejects.
            scope_handle = tar.extractfile("scope.json")
            if scope_handle is None:
                raise ArchiveError("archive is missing its scope")
            scope_path = Path(temp_dir) / "scope.json"
            scope_path.write_bytes(scope_handle.read())
            _require_compilable_scope(scope_path)
            verification = AuditLog(log_path).verify()
            if manifest.audit_entries and not verification.valid:
                raise ArchiveError(f"archive audit chain is broken: {verification.error}")
            if verification.entries != manifest.audit_entries:
                raise ArchiveError("archive audit entry count does not match its manifest")
            if manifest.audit_entries and verification.last_hash != manifest.audit_last_hash:
                raise ArchiveError("archive audit chain head does not match its manifest")
            # Attest here as well as after extraction, so `import --check`
            # cannot approve an archive that a real import would refuse.
            attested = Path(temp_dir)
            _write_member(tar, "engagement.yaml", attested / "engagement.yaml")
            _write_member(tar, "scope.json", attested / "scope.json")
            _archived_scope_attestation(attested, manifest.engagement_id)
    finally:
        tar.close()
    return manifest


def _require_compilable_scope(scope_path: Path) -> None:
    """Refuse an imported scope the matcher could not evaluate.

    ``Scope`` structural validation only trims strings.  A scope file that
    loads but does not compile denies every target at match time, so importing
    one would restore an engagement whose scope reads as authorized and
    enforces nothing.
    """

    try:
        scope = load_scope(scope_path)
    except ScopeError as exc:
        raise ArchiveError(f"archive scope is unreadable: {exc}") from exc
    validation = validate_scope(scope, allow_empty=True)
    if not validation.valid:
        raise ArchiveError(
            "archive scope does not compile: " + "; ".join(validation.errors)
        )


def _write_member(tar: tarfile.TarFile, name: str, destination: Path) -> None:
    handle = tar.extractfile(name)
    if handle is None:
        raise ArchiveError(f"archive member {name} is not a regular file")
    destination.write_bytes(handle.read())


def import_engagement(
    paths: Paths,
    archive: Path,
    *,
    as_id: str | None = None,
    force: bool = False,
    check_only: bool = False,
    sink: Sink | None = None,
) -> ArchiveReport:
    """Verify an archive and restore it under a fresh engagement directory."""

    manifest = verify_archive(archive)
    engagement_id = validate_engagement_id(as_id or manifest.engagement_id)
    if check_only:
        return ArchiveReport(
            engagement_id=engagement_id,
            path=archive.expanduser(),
            files=len(manifest.files),
            size=sum(int(item["size"]) for item in manifest.files),
            sha256=_sha256_file(archive.expanduser()),
            includes_secrets=manifest.includes_secrets,
        )

    paths.ensure()
    root = paths.engagement_dir(engagement_id)
    if root.exists() and not force:
        raise ArchiveError(
            f"engagement {engagement_id} already exists; pass --as with another id "
            "or --force to replace it"
        )

    staging = paths.engagements_dir / f".import-{engagement_id}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, mode=0o700)

    _, tar = _load_manifest(archive.expanduser())
    try:
        for item in manifest.files:
            handle = tar.extractfile(item["path"])
            if handle is None:
                raise ArchiveError(f"archive member {item['path']} is not a regular file")
            destination = staging / item["path"]
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(handle, out)
            destination.chmod(int(item["mode"]))
            # Verify what was actually restored: verification opened the
            # archive earlier, so re-read the bytes on disk instead of trusting
            # that the second open saw the same file.
            restored = _sha256_file(destination)
            if restored != str(item["sha256"]):
                raise ArchiveError(
                    f"restored member {item['path']} does not match its checksum"
                )
    finally:
        tar.close()

    if engagement_id != manifest.engagement_id:
        _rewrite_id(staging / "engagement.yaml", engagement_id)
    for directory in ("workspace", "evidence", "reports"):
        (staging / directory).mkdir(parents=True, exist_ok=True, mode=0o700)

    # Attest the restored binding before it becomes the live directory: a
    # scope the archived chain never bound must not start a runner under a
    # fresh `engagement.scope_changed` written by the importer.
    attested = _archived_scope_attestation(staging, manifest.engagement_id)

    # An imported scope is a write path like any other: it must compile, or the
    # restored engagement silently denies every target.  Fail before the
    # staging directory is swapped in, so a rejected archive leaves the
    # existing engagement untouched.  This runs even when the archive carries
    # no attestation, because pre-binding exports import unbound but still
    # have to compile.
    try:
        _require_compilable_scope(staging / "scope.json")
    except ArchiveError:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    previous_hash = ""
    if root.exists():
        try:
            previous_hash = str(
                yaml.safe_load((root / "engagement.yaml").read_text("utf-8")).get(
                    "scope_hash"
                )
                or ""
            )
        except (OSError, ValueError, yaml.YAMLError):
            previous_hash = ""
    if root.exists():
        shutil.rmtree(root)
    staging.replace(root)

    # Place the audit chain at its canonical location. For a vault-backed
    # engagement this is outside the engagement directory.
    audit_target = paths.engagement_audit_file(engagement_id)
    if audit_target.resolve().parent != root.resolve():
        audit_target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        extracted_audit = root / "audit.jsonl"
        if extracted_audit.is_symlink():
            extracted_audit.unlink()
        elif extracted_audit.is_file():
            extracted_audit.replace(audit_target)
        with contextlib.suppress(OSError):
            audit_target.chmod(0o600)

    renamed = engagement_id != manifest.engagement_id
    AuditLog(paths.platform_audit_file(), vault=Vault(paths), sink=sink).append(
        "engagement.imported",
        engagement=engagement_id,
        data={
            "source": str(archive.expanduser()),
            "sha256": _sha256_file(archive.expanduser()),
            "renamed": renamed,
            "replaced": force,
            "files": len(manifest.files),
        },
    )
    engagement_audit = AuditLog(
        paths.engagement_audit_file(engagement_id),
        vault=Vault(paths),
        sink=sink,
        chain=engagement_id,
    )
    engagement_audit.append(
        "engagement.imported",
        engagement=engagement_id,
        data={"source": str(archive.expanduser()), "files": len(manifest.files)},
    )
    # A rename rewrites the engagement id but not the archived audit history, so
    # the binding would filter every old entry out. Re-attest the restored scope
    # here: the archived chain attested it, and the operator asked for this id.
    # An archive from before the binding has nothing to re-attest, so the
    # restored engagement stays unbound and cannot start a runner.
    if attested:
        engagement_audit.append(
            "engagement.scope_changed",
            engagement=engagement_id,
            data={
                "scope_hash": attested,
                "reason": "restored from an archive",
                "source_id": manifest.engagement_id,
                # What the replaced binding was, so a `--force` that widens or
                # narrows the scope leaves both hashes in the audit chain.
                "previous_scope_hash": previous_hash,
            },
        )
    return ArchiveReport(
        engagement_id=engagement_id,
        path=archive.expanduser(),
        files=len(manifest.files),
        size=sum(int(item["size"]) for item in manifest.files),
        sha256=_sha256_file(archive.expanduser()),
        includes_secrets=manifest.includes_secrets,
    )


def _rewrite_id(engagement_file: Path, engagement_id: str) -> None:
    raw = yaml.safe_load(engagement_file.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ArchiveError("restored engagement file is not a mapping")
    raw["id"] = engagement_id
    runtime = raw.get("runtime")
    if isinstance(runtime, dict):
        runtime["container_name"] = f"haibox-{engagement_id}"
        if runtime.get("network_name") not in (None, "none"):
            runtime["network_name"] = f"haibox-{engagement_id}-net"
    engagement_file.write_text(
        yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    engagement_file.chmod(0o600)
