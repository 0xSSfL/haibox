"""The off-VM append-only sink for audit entries and evidence copies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haibox.audit import AuditLog
from haibox.errors import AuditError, EvidenceError, SinkError
from haibox.evidence import EvidenceStore
from haibox.sink import Sink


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
    manager.create("demo", scope=Scope(allowed=["10.10.20.5"]), uid=1000, gid=1000)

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
