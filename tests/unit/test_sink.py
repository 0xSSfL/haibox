"""The off-VM append-only sink for audit entries and evidence copies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haibox.audit import AuditLog, reconcile_sink, sink_chain_state
from haibox.errors import AuditError, EvidenceError, SinkError
from haibox.evidence import EvidenceStore
from haibox.sink import Sink
from tests.conftest import TEST_GID, TEST_UID


def _sink(tmp_path: Path) -> Sink:
    """A sink on another volume: the root directory has to exist."""

    root = tmp_path / "sink"
    root.mkdir(parents=True, exist_ok=True)
    return Sink(root)


def test_unconfigured_sink_is_inert(tmp_path: Path) -> None:
    sink = Sink(None)
    assert not sink.configured
    status = sink.status()
    assert not status.configured
    assert not status.available


def test_audit_entries_are_appended_to_the_sink_and_stay_verifiable(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    local = tmp_path / "local" / "audit.jsonl"
    log = AuditLog(local, sink=sink, chain="demo")
    log.append("engagement.created", engagement="demo", data={"id": "demo"})
    log.append("evidence.added", engagement="demo", data={"id": "ev-1"})

    copied = sink.audit_file("demo")
    assert copied.exists()
    assert copied.read_text(encoding="utf-8").count("\n") == 2
    # The sink copy is the same hash chain, so it verifies on its own.
    assert AuditLog(copied).verify().valid
    assert AuditLog(local).verify().valid


def test_the_sink_never_rewrites_an_existing_entry(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    local = tmp_path / "local" / "audit.jsonl"
    log = AuditLog(local, sink=sink, chain="demo")
    log.append("one", engagement="demo")
    first = sink.audit_file("demo").read_text(encoding="utf-8")
    log.append("two", engagement="demo")
    second = sink.audit_file("demo").read_text(encoding="utf-8")
    assert second.startswith(first)
    assert len(second) > len(first)


def test_a_missing_sink_directory_fails_closed(tmp_path: Path) -> None:
    sink = Sink(tmp_path / "missing")
    log = AuditLog(tmp_path / "local" / "audit.jsonl", sink=sink, chain="demo")
    with pytest.raises(AuditError) as excinfo:
        log.append("engagement.created", engagement="demo")
    assert "off-VM sink copy failed" in str(excinfo.value)


def test_evidence_is_copied_into_the_sink(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    source = tmp_path / "artifact.txt"
    source.write_text("evidence", encoding="utf-8")
    store = EvidenceStore(tmp_path / "evidence" / "demo", sink=sink, engagement="demo")
    entry = store.add(source, note="a note")

    copied = sink.evidence_dir("demo") / entry.id
    assert copied.exists()
    assert copied.read_text(encoding="utf-8") == "evidence"
    assert copied.stat().st_mode & 0o777 == 0o400
    assert [item.id for item in store.list()] == [entry.id]


def test_the_sink_refuses_to_overwrite_evidence(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    source = tmp_path / "artifact.txt"
    source.write_text("evidence", encoding="utf-8")
    entry = EvidenceStore(tmp_path / "evidence" / "demo", sink=sink, engagement="demo").add(source)
    with pytest.raises(SinkError):
        sink.store_evidence("demo", entry.id, source)


def test_a_failing_sink_copy_is_reported_for_evidence(tmp_path: Path) -> None:
    sink = Sink(tmp_path / "missing")
    source = tmp_path / "artifact.txt"
    source.write_text("evidence", encoding="utf-8")
    store = EvidenceStore(tmp_path / "evidence" / "demo", sink=sink, engagement="demo")
    with pytest.raises(EvidenceError) as excinfo:
        store.add(source)
    assert "off-VM sink copy failed" in str(excinfo.value)


def test_the_sink_mirror_carries_the_redacted_payload(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = AuditLog(tmp_path / "local" / "audit.jsonl", sink=sink, chain="platform")
    log.append("secret.set", data={"name": "token", "password": "s3cr3t"})
    entry = json.loads(sink.audit_file("platform").read_text(encoding="utf-8").splitlines()[0])
    assert "s3cr3t" not in json.dumps(entry)


def test_the_engagement_lifecycle_events_reach_the_sink(tmp_path: Path) -> None:
    """The lifecycle events are written through the sink-aware chain writer."""

    from haibox.engagement import EngagementManager
    from haibox.models import Scope
    from haibox.paths import Paths

    sink = _sink(tmp_path)
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    manager = EngagementManager(paths, sink=sink)
    manager.create("demo", scope=Scope(allowed=["10.10.20.5"]), uid=TEST_UID, gid=TEST_GID)

    copied = sink.audit_file("demo")
    assert copied.exists()
    entries = [json.loads(line) for line in copied.read_text(encoding="utf-8").splitlines()]
    assert any(entry.get("event") == "engagement.created" for entry in entries)

    platform = sink.audit_file("platform")
    assert platform.exists()
    platform_entries = [
        json.loads(line) for line in platform.read_text(encoding="utf-8").splitlines()
    ]
    assert any(entry.get("event") == "engagement.created" for entry in platform_entries)


# --------------------------------------------------------------------------
# Recovery: the sink copy can be behind after an outage.  It must never
# develop a silent gap, and recovery must only append.
# --------------------------------------------------------------------------


def _local_log(tmp_path: Path, sink: Sink | None = None, chain: str = "demo") -> AuditLog:
    return AuditLog(tmp_path / "local" / "audit.jsonl", sink=sink, chain=chain)


def test_a_missed_entry_is_detected_and_blocks_the_next_write(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    log.append("one", engagement="demo")

    # Simulate an outage that dropped the sink copy after the local write.
    stashed = tmp_path / "stashed"
    assert sink.root is not None
    sink.root.rename(stashed)
    with pytest.raises(AuditError) as excinfo:
        log.append("two", engagement="demo")
    assert "off-VM sink copy failed" in str(excinfo.value)

    stashed.rename(sink.root)
    state = sink_chain_state(log, sink)
    assert state.state == "sink-behind"
    assert state.local_entries == 2
    assert state.sink_entries == 1

    # A later write must not append a gap: it fails closed until recovery.
    with pytest.raises(AuditError) as excinfo:
        log.append("three", engagement="demo")
    assert "sink-reconcile" in str(excinfo.value)

    # The failed write left the local chain at three entries; two are missing.
    assert reconcile_sink(log, sink) == 2
    assert sink_chain_state(log, sink).in_sync
    log.append("four", engagement="demo")
    assert sink_chain_state(log, sink).in_sync


def test_a_duplicate_delivery_is_idempotent(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    entry = log.append("one", engagement="demo")
    target = sink.audit_file("demo")
    before = target.read_text(encoding="utf-8")

    sink.append_audit(
        entry,
        chain="demo",
        expect_prev_hash=str(entry["prev_hash"]),
        expect_seq=int(entry["seq"]),
    )
    assert target.read_text(encoding="utf-8") == before


def test_an_entry_that_does_not_continue_the_sink_chain_is_refused(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    entry = log.append("one", engagement="demo")

    with pytest.raises(SinkError) as excinfo:
        sink.append_audit(
            {**entry, "seq": 5, "prev_hash": "f" * 64, "hash": "e" * 64},
            chain="demo",
            expect_prev_hash="f" * 64,
            expect_seq=5,
        )
    assert "behind or divergent" in str(excinfo.value)


def test_reconcile_refuses_a_divergent_sink_and_leaves_it_alone(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    log.append("one", engagement="demo")
    log.append("two", engagement="demo")

    other = AuditLog(tmp_path / "other.jsonl", chain="demo")
    other.append("different-one", engagement="demo")
    other.append("different-two", engagement="demo")
    target = sink.audit_file("demo")
    target.write_bytes(Path(other.path).read_bytes())
    before = target.read_bytes()

    state = sink_chain_state(log, sink)
    assert state.state == "diverged"
    with pytest.raises(AuditError) as excinfo:
        reconcile_sink(log, sink)
    assert "left untouched" in str(excinfo.value)
    assert target.read_bytes() == before


def test_reconcile_refuses_a_corrupt_sink_chain(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    log.append("one", engagement="demo")
    sink.audit_file("demo").write_text('{"seq": 1, "hash": "broken"\n', encoding="utf-8")

    state = sink_chain_state(log, sink)
    assert state.state == "sink-unreadable"
    with pytest.raises(AuditError):
        reconcile_sink(log, sink)


def test_reconcile_refuses_a_sink_that_is_ahead(tmp_path: Path) -> None:
    from haibox.audit import _hash_payload

    sink = _sink(tmp_path)
    log = _local_log(tmp_path, sink)
    entry = log.append("one", engagement="demo")
    fabricated = {
        "seq": 2,
        "timestamp": "2026-11-18T00:00:00+0000",
        "event": "extra",
        "actor": "tester",
        "engagement": "demo",
        "data": {},
        "prev_hash": entry["hash"],
    }
    fabricated["hash"] = _hash_payload(fabricated)
    sink.append_audit(
        fabricated,
        chain="demo",
        expect_prev_hash=str(entry["hash"]),
        expect_seq=2,
    )
    state = sink_chain_state(log, sink)
    assert state.state == "sink-ahead"
    with pytest.raises(AuditError) as excinfo:
        reconcile_sink(log, sink)
    assert "left untouched" in str(excinfo.value)


def test_an_interrupted_sink_write_is_detected(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    target = sink.audit_file("demo")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('{"seq": 1', encoding="utf-8")
    with pytest.raises(SinkError) as excinfo:
        sink.read_audit("demo")
    assert "corrupt" in str(excinfo.value)


# --------------------------------------------------------------------------
# Destruction goes through the vault- and sink-aware chains.
# --------------------------------------------------------------------------


def test_destruction_is_recorded_in_both_chains_and_the_sink(tmp_path: Path) -> None:
    from haibox.engagement import EngagementManager
    from haibox.models import Scope
    from haibox.paths import Paths

    sink = _sink(tmp_path)
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    manager = EngagementManager(paths, sink=sink)
    manager.create("demo", scope=Scope(allowed=["10.10.20.5"]), uid=TEST_UID, gid=TEST_GID)
    manager.archive("demo")
    manager.destroy("demo", force=True)

    assert not paths.engagement_dir("demo").exists()
    engagement_sink = [
        json.loads(line)
        for line in sink.audit_file("demo").read_text(encoding="utf-8").splitlines()
    ]
    platform_sink = [
        json.loads(line)
        for line in sink.audit_file("platform").read_text(encoding="utf-8").splitlines()
    ]
    assert any(entry.get("event") == "engagement.destroyed" for entry in engagement_sink)
    assert any(entry.get("event") == "engagement.destroyed" for entry in platform_sink)
    # Exactly one destruction event per chain: the fix must not duplicate it.
    assert [entry["event"] for entry in engagement_sink].count("engagement.destroyed") == 1
    assert [entry["event"] for entry in platform_sink].count("engagement.destroyed") == 1
    assert AuditLog(paths.platform_audit_file()).verify().valid


def test_a_failing_sink_prevents_destruction(tmp_path: Path) -> None:
    from haibox.engagement import EngagementManager
    from haibox.models import Scope
    from haibox.paths import Paths

    sink = _sink(tmp_path)
    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    manager = EngagementManager(paths, sink=sink)
    manager.create("demo", scope=Scope(allowed=["10.10.20.5"]), uid=TEST_UID, gid=TEST_GID)
    manager.archive("demo")

    assert sink.root is not None
    sink.root.rename(tmp_path / "sink-offline")
    with pytest.raises(AuditError):
        manager.destroy("demo", force=True)
    # The data is still there: an unrecorded destruction must not delete it.
    assert paths.engagement_dir("demo").is_dir()


def test_a_vault_failure_prevents_destruction(tmp_path: Path) -> None:
    from haibox.engagement import EngagementManager
    from haibox.models import Scope
    from haibox.paths import Paths, VaultPaths
    from haibox.vault import Vault

    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure()
    EngagementManager(paths).create(
        "demo", scope=Scope(allowed=["10.10.20.5"]), uid=TEST_UID, gid=TEST_GID
    )
    EngagementManager(paths).archive("demo")

    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    configured = paths.with_vault(VaultPaths(root=vault_root, uid=424242, gid=424242))
    with pytest.raises(Exception) as excinfo:
        EngagementManager(
            configured, vault=Vault(configured, runner_uid=TEST_UID)
        ).destroy("demo", force=True)
    assert "424242" in str(excinfo.value)
    assert paths.engagement_dir("demo").is_dir()


def test_the_sink_refuses_path_traversal_in_an_evidence_name(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    source = tmp_path / "artifact.txt"
    source.write_text("evidence", encoding="utf-8")
    with pytest.raises(SinkError):
        sink.evidence_dir("../escape")
    with pytest.raises(SinkError):
        sink.store_evidence("demo", "../../escape", source)
    with pytest.raises(SinkError):
        sink.store_evidence("demo", "a/b", source)
