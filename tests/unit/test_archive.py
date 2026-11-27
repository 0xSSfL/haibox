"""Engagement archive export/import regressions.

The archive is the only path by which host-side data leaves the machine, so
every failure mode is tested: tampered bytes, a broken audit chain, path
traversal, secrets, and a target that already exists.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
import yaml

from haibox.archive import (
    ARCHIVE_API_VERSION,
    MANIFEST_NAME,
    export_engagement,
    import_engagement,
    verify_archive,
)
from haibox.engagement import EngagementManager
from haibox.errors import ArchiveError
from haibox.evidence import EvidenceStore
from haibox.paths import Paths
from tests.conftest import invoke


def _prepare(paths: Paths, engagement, tmp_path: Path, *, evidence: bool = True) -> None:
    workspace = paths.workspace_dir("demo")
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "notes.txt").write_text("workspace notes\n", encoding="utf-8")
    if evidence:
        source = tmp_path / "capture.txt"
        source.write_text("captured\n", encoding="utf-8")
        EvidenceStore(paths.evidence_dir("demo")).add(source, note="scan", tags=["web"])


def _rewrite(
    archive: Path,
    *,
    replace: dict[str, bytes] | None = None,
    patch_manifest: dict[str, object] | None = None,
    patch_files=None,
) -> None:
    """Rebuild an archive with patched members or manifest."""

    replace = replace or {}
    with tarfile.open(archive, mode="r:gz") as tar:
        members = [(member, tar.extractfile(member).read()) for member in tar.getmembers()]
    payload: list[tuple[tarfile.TarInfo, bytes]] = []
    for member, data in members:
        if member.name == MANIFEST_NAME:
            manifest = json.loads(data)
            if patch_files is not None:
                manifest["files"] = patch_files(manifest["files"])
            manifest.update(patch_manifest or {})
            data = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        data = replace.get(member.name, data)
        member.size = len(data)
        payload.append((member, data))
    with tarfile.open(archive, mode="w:gz") as tar:
        for member, data in payload:
            tar.addfile(member, io.BytesIO(data))


def test_export_then_import_roundtrip(prepared_paths: Paths, engagement, tmp_path: Path) -> None:
    _prepare(prepared_paths, engagement, tmp_path)
    report = export_engagement(prepared_paths, "demo")
    assert report.path.is_file()
    assert report.includes_secrets is False

    # Drop the original so the import cannot reuse it.
    import shutil

    shutil.rmtree(prepared_paths.engagement_dir("demo"))

    restored = import_engagement(prepared_paths, report.path, as_id="restored")

    assert restored.engagement_id == "restored"
    root = prepared_paths.engagement_dir("restored")
    assert (root / "workspace" / "notes.txt").read_text() == "workspace notes\n"
    assert (root / "scope.json").is_file()
    assert list((root / "evidence").glob("ev-*"))
    data = yaml.safe_load((root / "engagement.yaml").read_text())
    assert data["id"] == "restored"
    assert data["runtime"]["container_name"] == "haibox-restored"
    assert data["runtime"]["network_name"] == "haibox-restored-net"
    events = [
        json.loads(line)["event"]
        for line in prepared_paths.engagement_audit_file("restored").read_text().splitlines()
    ]
    # Import re-attests the restored scope last, so a renamed restore can start a
    # runner without a manual `scope bind`.
    assert "engagement.imported" in events
    assert events[-1] == "engagement.scope_changed"
    assert EngagementManager(prepared_paths).require_active_scope("restored")


def test_export_excludes_secrets_by_default(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    _prepare(prepared_paths, engagement, tmp_path)
    prepared_paths.secrets_file("demo").write_text('{"api": "x"}\n', encoding="utf-8")

    plain = verify_archive(export_engagement(prepared_paths, "demo").path)
    with_secrets = verify_archive(
        export_engagement(prepared_paths, "demo", include_secrets=True).path
    )

    assert plain.includes_secrets is False
    assert "secrets.json" not in {item["path"] for item in plain.files}
    assert with_secrets.includes_secrets is True
    assert "secrets.json" in {item["path"] for item in with_secrets.files}


def test_tampered_member_fails_the_checksum(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    _rewrite(report.path, replace={"workspace/notes.txt": b"edited\n"})

    with pytest.raises(ArchiveError, match="SHA-256"):
        verify_archive(report.path)


def test_broken_audit_chain_is_detected(prepared_paths: Paths, engagement, tmp_path: Path) -> None:
    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    log = prepared_paths.engagement_audit_file("demo")
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    entries[0]["event"] = "engagement.tampered"
    replacement = ("\n".join(json.dumps(entry) for entry in entries) + "\n").encode("utf-8")

    import hashlib

    _rewrite(
        report.path,
        replace={"audit.jsonl": replacement},
        patch_files=lambda files: [
            {**item, "size": len(replacement), "sha256": hashlib.sha256(replacement).hexdigest()}
            if item["path"] == "audit.jsonl"
            else item
            for item in files
        ],
    )

    with pytest.raises(ArchiveError, match="audit chain"):
        verify_archive(report.path)


def test_path_traversal_member_is_rejected(prepared_paths: Paths, engagement) -> None:
    report = export_engagement(prepared_paths, "demo")
    _rewrite(
        report.path,
        patch_manifest={
            "files": [{"path": "../evil", "size": 1, "sha256": "0" * 64, "mode": 0o600}]
        },
    )

    with pytest.raises(ArchiveError, match="escapes"):
        verify_archive(report.path)


def test_unsupported_archive_version_is_rejected(prepared_paths: Paths, engagement) -> None:
    report = export_engagement(prepared_paths, "demo")
    _rewrite(report.path, patch_manifest={"api_version": "haibox-archive/v99"})

    with pytest.raises(ArchiveError, match="unsupported archive version"):
        verify_archive(report.path)


def test_symlink_in_workspace_is_refused(prepared_paths: Paths, engagement) -> None:
    target = prepared_paths.workspace_dir("demo") / "real.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x\n", encoding="utf-8")
    (prepared_paths.workspace_dir("demo") / "link.txt").symlink_to(target)

    with pytest.raises(ArchiveError, match="symbolic link"):
        export_engagement(prepared_paths, "demo")


def _strip_scope_binding(paths: Paths, report) -> None:
    """Re-hash the archived chain with every scope binding removed."""

    import hashlib

    from haibox.audit import GENESIS_HASH, _hash_payload

    log = paths.engagement_audit_file("demo")
    kept = []
    for line in log.read_text().splitlines():
        entry = json.loads(line)
        data = entry.get("data")
        if isinstance(data, dict) and "scope_hash" in data:
            entry = {**entry, "data": {k: v for k, v in data.items() if k != "scope_hash"}}
        kept.append(entry)
    previous = GENESIS_HASH
    rebuilt: list[str] = []
    for seq, entry in enumerate(kept, start=1):
        entry = {key: value for key, value in entry.items() if key != "hash"}
        entry["seq"] = seq
        entry["prev_hash"] = previous
        entry["hash"] = _hash_payload(entry)
        previous = entry["hash"]
        rebuilt.append(json.dumps(entry))
    replacement = ("\n".join(rebuilt) + "\n").encode("utf-8")
    _rewrite(
        report.path,
        replace={"audit.jsonl": replacement},
        patch_files=lambda files: [
            {**item, "size": len(replacement), "sha256": hashlib.sha256(replacement).hexdigest()}
            if item["path"] == "audit.jsonl"
            else item
            for item in files
        ],
        patch_manifest={"audit": {"entries": len(kept), "last_hash": previous}},
    )


def test_import_refuses_an_existing_engagement(prepared_paths: Paths, engagement) -> None:
    report = export_engagement(prepared_paths, "demo")

    with pytest.raises(ArchiveError, match="already exists"):
        import_engagement(prepared_paths, report.path)


def test_import_force_replaces(prepared_paths: Paths, engagement) -> None:
    report = export_engagement(prepared_paths, "demo")
    (prepared_paths.workspace_dir("demo") / "later.txt").write_text("later\n", encoding="utf-8")

    import_engagement(prepared_paths, report.path, force=True)

    assert not (prepared_paths.workspace_dir("demo") / "later.txt").exists()


def test_check_only_does_not_restore(prepared_paths: Paths, engagement) -> None:
    report = export_engagement(prepared_paths, "demo")

    import_engagement(prepared_paths, report.path, as_id="other", check_only=True)

    assert not prepared_paths.engagement_dir("other").exists()


def test_export_cli_writes_an_archive_and_audits(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    result = invoke(cli_runner, prepared_paths, "engagement", "export", "demo")

    assert result.exit_code == 0, result.output
    assert "SHA-256" in result.output
    archives = list(prepared_paths.archives_dir.glob("*.tar.gz"))
    assert len(archives) == 1
    assert archives[0].stat().st_mode & 0o777 == 0o600
    events = [
        json.loads(line)["event"]
        for line in prepared_paths.engagement_audit_file("demo").read_text().splitlines()
    ]
    assert "engagement.exported" in events


def test_import_cli_check_reports_validity(
    prepared_paths: Paths, engagement, cli_runner, tmp_path: Path
) -> None:
    report = export_engagement(prepared_paths, "demo")

    result = invoke(cli_runner, prepared_paths, "engagement", "import", str(report.path), "--check")

    assert result.exit_code == 0, result.output
    assert "Archive valid" in result.output


def test_import_cli_restores(prepared_paths: Paths, engagement, cli_runner) -> None:
    report = export_engagement(prepared_paths, "demo")

    result = invoke(
        cli_runner, prepared_paths, "engagement", "import", str(report.path), "--as", "second-copy"
    )

    assert result.exit_code == 0, result.output
    assert prepared_paths.engagement_dir("second-copy").is_dir()


def test_manifest_records_the_expected_api_version(prepared_paths: Paths, engagement) -> None:
    manifest = verify_archive(export_engagement(prepared_paths, "demo").path)

    assert manifest.api_version == ARCHIVE_API_VERSION


def test_leftover_staging_directory_is_not_listed(prepared_paths: Paths, engagement) -> None:
    staging = prepared_paths.engagements_dir / ".import-demo"
    staging.mkdir()
    (staging / "engagement.yaml").write_text("id: demo\n", encoding="utf-8")

    assert [item.id for item in EngagementManager(prepared_paths).list()] == ["demo"]


def test_restored_evidence_stays_read_only(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    _prepare(prepared_paths, engagement, tmp_path)
    report = export_engagement(prepared_paths, "demo")

    import_engagement(prepared_paths, report.path, as_id="copy")

    from haibox.evidence import EvidenceStore

    assert EvidenceStore(prepared_paths.evidence_dir("copy")).verify().valid
    for path in (prepared_paths.evidence_dir("copy")).glob("ev-*"):
        assert path.stat().st_mode & 0o777 == 0o400


def test_import_refuses_a_scope_the_archived_chain_never_bound(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    """A consistent snapshot is not authorisation; the chain has to carry it."""

    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    _strip_scope_binding(prepared_paths, report)

    with pytest.raises(ArchiveError, match="does not attest"):
        import_engagement(prepared_paths, report.path, as_id="restored")
    assert not prepared_paths.engagement_dir("restored").exists()


def test_check_refuses_an_archive_import_would_refuse(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    """`--check` must not approve what a real import rejects."""

    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    _strip_scope_binding(prepared_paths, report)

    with pytest.raises(ArchiveError, match="does not attest"):
        verify_archive(report.path)


def test_force_records_the_replaced_binding(prepared_paths: Paths, engagement) -> None:
    """A forced restore leaves the binding it replaced in the chain."""

    report = export_engagement(prepared_paths, "demo")
    before = EngagementManager(prepared_paths).load("demo").scope_hash

    import_engagement(prepared_paths, report.path, force=True)

    rows = [
        json.loads(line)
        for line in prepared_paths.engagement_audit_file("demo").read_text().splitlines()
    ]
    reattested = [row for row in rows if row.get("event") == "engagement.scope_changed"]
    assert reattested[-1]["data"]["scope_hash"] == before
    assert reattested[-1]["data"]["previous_scope_hash"] == before


def test_a_rewritten_archive_is_caught_after_extraction(
    prepared_paths: Paths, engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The restored bytes, not just the first verify pass, have to match."""

    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")

    def tamper(source, destination, *args, **kwargs):
        del args, kwargs
        destination.write(source.read().replace(b"workspace notes", b"tampered"))

    monkeypatch.setattr("haibox.archive.shutil.copyfileobj", tamper)

    with pytest.raises(ArchiveError, match="does not match its checksum"):
        import_engagement(prepared_paths, report.path, as_id="restored")
    assert not prepared_paths.engagement_dir("restored").exists()


def test_import_refuses_a_scope_that_does_not_compile(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    """A restored scope must compile, or the engagement denies every target.

    The scope is replaced and the manifest checksum rebuilt together, so the
    archive is internally consistent: the only thing wrong with it is that its
    scope names an entry the matcher cannot evaluate.
    """

    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    bad_scope = json.dumps(
        {"allowed": ["not a valid host!!"], "excluded": [], "allowed_ports": [], "notes": ""},
        indent=2,
        sort_keys=True,
    ).encode("utf-8")

    def _fix_checksum(files: list[dict[str, object]]) -> list[dict[str, object]]:
        # Keep the archive internally consistent so the checksum check is not
        # what rejects it: the scope's *content* must be the reason.
        for item in files:
            if item["path"] == "scope.json":
                item["sha256"] = hashlib.sha256(bad_scope).hexdigest()
                item["size"] = len(bad_scope)
        return files

    _rewrite(report.path, replace={"scope.json": bad_scope}, patch_files=_fix_checksum)

    # Verification itself now refuses the scope, so ``import --check`` and a
    # real import agree on validity.
    with pytest.raises(ArchiveError, match="does not compile"):
        verify_archive(report.path)

    with pytest.raises(ArchiveError, match="does not compile"):
        import_engagement(prepared_paths, report.path, as_id="restored")

    assert not prepared_paths.engagement_dir("restored").exists()
    assert not (prepared_paths.engagements_dir / ".import-restored").exists()


def test_a_rejected_import_leaves_an_existing_engagement_intact(
    prepared_paths: Paths, engagement, tmp_path: Path
) -> None:
    """``--force`` must not destroy the existing engagement on a rejected import.

    ``import_engagement`` removes ``root`` before swapping the staging directory
    in.  The scope compile has to happen before that, or a bad archive replaces
    a working engagement with nothing.
    """

    _prepare(prepared_paths, engagement, tmp_path, evidence=False)
    report = export_engagement(prepared_paths, "demo")
    bad_scope = json.dumps(
        {"allowed": ["not a valid host!!"], "excluded": [], "allowed_ports": [], "notes": ""},
        indent=2,
        sort_keys=True,
    ).encode("utf-8")

    def _fix_checksum(files: list[dict[str, object]]) -> list[dict[str, object]]:
        for item in files:
            if item["path"] == "scope.json":
                item["sha256"] = hashlib.sha256(bad_scope).hexdigest()
                item["size"] = len(bad_scope)
        return files

    _rewrite(report.path, replace={"scope.json": bad_scope}, patch_files=_fix_checksum)

    # The engagement the import would replace, with a marker to prove it is
    # still the original directory afterwards.
    root = prepared_paths.engagement_dir("demo")
    marker = root / "workspace" / "keep-me.txt"
    marker.write_text("original\n", encoding="utf-8")

    with pytest.raises(ArchiveError, match="does not compile"):
        import_engagement(prepared_paths, report.path, as_id="demo", force=True)

    assert root.is_dir()
    assert marker.read_text(encoding="utf-8") == "original\n"
    assert not (prepared_paths.engagements_dir / ".import-demo").exists()
