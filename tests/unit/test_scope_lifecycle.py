"""Scope lifecycle, audit binding, and authorisation window (A1).

The scope is a safety control and evidence, not a mutable note: it records who
authorised it, under which reference, for which window, and the hash of the
exact content that was authorised.  The hash lives in the hash-chained audit
log, never in the scope file itself.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.engagement import EngagementManager
from haibox.errors import EngagementError, ScopeError
from haibox.models import Scope
from haibox.paths import Paths
from haibox.report import render_markdown
from haibox.scope import (
    check_scope_window,
    compute_scope_hash,
    load_scope,
    scope_to_json,
    validate_scope,
)
from haibox.utils.time import utc_now
from tests.conftest import TEST_GID, TEST_UID, invoke


def _manager(paths: Paths) -> EngagementManager:
    paths.ensure()
    return EngagementManager(paths)


def _create(manager: EngagementManager, scope: Scope | None = None, **kwargs):
    return manager.create(
        "demo",
        name="Demo",
        scope=scope or Scope(allowed=["10.10.20.5"], allowed_ports=[443]),
        uid=TEST_UID,
        gid=TEST_GID,
        set_current=False,
        **kwargs,
    )


def test_create_stamps_the_lifecycle_and_records_the_hash(paths: Paths) -> None:
    manager = _manager(paths)
    expires = utc_now() + timedelta(days=1)
    engagement = _create(
        manager,
        authorized_by="Jane Operator",
        authorization_ref="SOW-2026-17",
        expires=expires,
    )

    assert engagement.scope.engagement_id == "demo"
    assert engagement.scope.authorized_by == "Jane Operator"
    assert engagement.scope.authorization_ref == "SOW-2026-17"
    assert engagement.scope.expires == expires
    assert engagement.scope.created_at is not None
    assert engagement.scope_hash == compute_scope_hash(engagement.scope)
    assert engagement.profile_hash
    assert engagement.scope_hash != engagement.profile_hash

    entries = AuditLog(paths.engagement_audit_file("demo")).read()
    created = [entry for entry in entries if entry["event"] == "engagement.created"]
    assert len(created) == 1
    data = created[0]["data"]
    assert data["scope_hash"] == engagement.scope_hash
    assert data["profile_hash"] == engagement.profile_hash
    assert data["scope"]["authorization_ref"] == "SOW-2026-17"

    on_disk = json.loads(paths.scope_file("demo").read_text(encoding="utf-8"))
    assert on_disk["authorization_ref"] == "SOW-2026-17"
    assert manager.require_active_scope("demo") == engagement.scope


def test_window_change_changes_the_hash(paths: Paths) -> None:
    manager = _manager(paths)
    engagement = _create(manager)
    base_hash = engagement.scope_hash

    later = engagement.scope.model_copy(update={"expires": utc_now() + timedelta(days=2)})
    assert compute_scope_hash(later) != base_hash
    referenced = engagement.scope.model_copy(update={"authorization_ref": "new-ref"})
    assert compute_scope_hash(referenced) != base_hash


def test_expired_scope_refuses_the_runtime_but_not_the_report(paths: Paths) -> None:
    manager = _manager(paths)
    engagement = _create(manager, expires=utc_now() - timedelta(minutes=1))

    with pytest.raises(ScopeError, match="expired"):
        manager.require_active_scope("demo")
    # Evidence and the report stay reachable after the window closes.
    markdown = render_markdown(paths, "demo")
    assert engagement.name in markdown


def test_scope_that_has_not_started_is_refused(paths: Paths) -> None:
    manager = _manager(paths)
    _create(manager, not_before=utc_now() + timedelta(hours=1))

    with pytest.raises(ScopeError, match="does not start until"):
        manager.require_active_scope("demo")


def test_scope_window_accepts_naive_timestamps_as_utc() -> None:
    scope = Scope.model_validate(
        {"allowed": ["10.0.0.1"], "not_before": "2026-01-01T00:00:00"}
    )
    assert scope.not_before is not None
    assert scope.not_before.tzinfo is not None


def test_window_must_be_ordered() -> None:
    with pytest.raises(ValueError, match="not_before must be earlier"):
        Scope.model_validate(
            {
                "allowed": ["10.0.0.1"],
                "not_before": "2026-02-01T00:00:00Z",
                "expires": "2026-01-01T00:00:00Z",
            }
        )


def test_check_scope_window_reports_the_reason() -> None:
    scope = Scope(allowed=["10.0.0.1"], expires=utc_now() - timedelta(seconds=1))
    state = check_scope_window(scope)
    assert not state.active
    assert "expired" in state.reason
    assert check_scope_window(Scope(allowed=["10.0.0.1"])).active


def test_tampered_scope_file_is_refused(paths: Paths) -> None:
    manager = _manager(paths)
    _create(manager)
    tampered = Scope(allowed=["10.10.20.0/24"], allowed_ports=[443])
    paths.scope_file("demo").write_text(scope_to_json(tampered), encoding="utf-8")

    with pytest.raises(ScopeError, match="differs from the frozen snapshot"):
        manager.scope("demo")
    with pytest.raises(ScopeError):
        manager.require_active_scope("demo")
    # The snapshot itself is intact and still says what was authorised.
    assert manager.load("demo").scope.allowed == ["10.10.20.5"]


def test_tampered_snapshot_is_refused(paths: Paths) -> None:
    manager = _manager(paths)
    engagement = _create(manager)
    raw = yaml.safe_load(paths.engagement_file("demo").read_text(encoding="utf-8"))
    raw["scope"]["allowed"] = ["10.10.20.0/24"]
    paths.engagement_file("demo").write_text(
        yaml.safe_dump(raw, sort_keys=False), encoding="utf-8"
    )

    with pytest.raises(EngagementError, match="no longer matches its frozen hash"):
        manager.load("demo")
    assert engagement.scope_hash


def test_unbound_legacy_scope_is_refused_until_it_is_attested(
    paths: Paths, cli_runner: CliRunner
) -> None:
    """An engagement created before binding has no frozen hash."""

    manager = _manager(paths)
    engagement = _create(manager)
    raw = yaml.safe_load(paths.engagement_file("demo").read_text(encoding="utf-8"))
    raw["scope_hash"] = ""
    paths.engagement_file("demo").write_text(
        yaml.safe_dump(raw, sort_keys=False), encoding="utf-8"
    )
    paths.engagement_audit_file("demo").unlink()

    with pytest.raises(ScopeError, match="no frozen scope hash"):
        manager.require_active_scope("demo")

    result = invoke(cli_runner, paths, "scope", "binding", "demo")
    assert result.exit_code == 1
    assert "not bound" in result.output.lower() or "is not bound" in result.output.lower()

    result = invoke(cli_runner, paths, "scope", "bind", "demo", "--yes")
    assert result.exit_code == 0, result.output

    assert manager.require_active_scope("demo").allowed == engagement.scope.allowed
    result = invoke(cli_runner, paths, "scope", "binding", "demo")
    assert result.exit_code == 0, result.output


def test_a_broken_audit_chain_blocks_the_scope(paths: Paths) -> None:
    """A forged scope hash is only as good as the chain that carries it."""

    manager = _manager(paths)
    _create(manager)
    audit_path = paths.engagement_audit_file("demo")
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    forged = json.loads(lines[-1])
    forged["data"] = {**forged["data"], "scope_hash": "f" * 64}
    lines[-1] = json.dumps(forged, sort_keys=True)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(ScopeError, match="audit chain for demo is broken"):
        manager.scope_binding("demo")
    with pytest.raises(ScopeError, match="audit chain for demo is broken"):
        manager.require_active_scope("demo")


def test_a_scope_hash_without_an_audit_binding_is_refused(
    paths: Paths, cli_runner: CliRunner
) -> None:
    """The frozen hash alone is not attestation; the audit chain must carry it."""

    manager = _manager(paths)
    _create(manager)
    paths.engagement_audit_file("demo").unlink()

    with pytest.raises(ScopeError, match="no scope hash in its audit chain"):
        manager.require_active_scope("demo")

    result = invoke(cli_runner, paths, "scope", "bind", "demo", "--yes")
    assert result.exit_code == 0, result.output
    assert manager.require_active_scope("demo").allowed


def test_bind_refuses_a_tampered_scope_file(paths: Paths, cli_runner: CliRunner) -> None:
    manager = _manager(paths)
    _create(manager)
    tampered = Scope(allowed=["10.10.20.0/24"], allowed_ports=[443])
    paths.scope_file("demo").write_text(scope_to_json(tampered), encoding="utf-8")

    result = invoke(cli_runner, paths, "scope", "bind", "demo", "--yes")
    assert result.exit_code != 0
    assert "differs from the frozen snapshot" in str(result.exception)


def test_bind_is_idempotent(paths: Paths, cli_runner: CliRunner) -> None:
    _create(_manager(paths))

    result = invoke(cli_runner, paths, "scope", "bind", "demo", "--yes")
    assert result.exit_code == 0
    assert "already bound" in result.output


def test_validate_scope_preserves_the_lifecycle_fields() -> None:
    expires = utc_now() + timedelta(days=1)
    scope = Scope(
        allowed=["10.0.0.1", "10.0.0.1"],
        authorized_by="Operator",
        authorization_ref="REF-1",
        expires=expires,
    )

    result = validate_scope(scope)

    assert result.valid
    assert result.warnings
    assert result.normalised.allowed == ["10.0.0.1"]
    assert result.normalised.authorized_by == "Operator"
    assert result.normalised.authorization_ref == "REF-1"
    assert result.normalised.expires == expires


def test_scope_entries_survive_a_json_round_trip(paths: Paths) -> None:
    manager = _manager(paths)
    engagement = _create(manager)
    reloaded = load_scope(paths.scope_file("demo"))
    assert reloaded == engagement.scope
    assert (
        Path(paths.scope_file("demo")).read_text(encoding="utf-8")
        == scope_to_json(engagement.scope)
    )
