"""Readiness preflight and one-command start (`up`)."""

from __future__ import annotations

import json
from datetime import timedelta

from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.engagement import EngagementManager
from haibox.errors import ImageError, ScopeError
from haibox.evidence import EvidenceStore
from haibox.models import Scope
from haibox.paths import Paths
from haibox.utils.time import utc_now
from tests.conftest import TEST_GID, TEST_UID, invoke
from tests.fakes import FakeRuntime


def _events(paths: Paths, engagement_id: str = "demo") -> list[str]:
    return [
        entry["event"]
        for entry in AuditLog(paths.engagement_audit_file(engagement_id)).read()
    ]


def _check(result, name: str) -> dict:
    payload = json.loads(result.output)
    return next(item for item in payload["checks"] if item["name"] == name)


def test_preflight_passes_on_a_ready_engagement(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "preflight")

    assert result.exit_code == 0, result.output
    assert "preflight" in result.output
    assert "preflight.checked" in _events(paths)


def test_preflight_keeps_the_checks_it_already_ran_when_a_log_is_unreadable(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    paths.engagement_audit_file("demo").write_text(
        '{"seq": 1, "broken\n', encoding="utf-8"
    )

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    payload = json.loads(result.output)
    names = {item["name"] for item in payload["checks"]}
    # Checks that ran before the failure survive; the failure is a check too.
    assert {"data directory", "docker daemon", "engagement", "scope entries"} <= names
    failed = [item for item in payload["checks"] if not item["ok"]]
    assert any("audit" in item["name"].lower() or "AuditError" in item["detail"] for item in failed)


def test_preflight_json_reports_each_check(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "preflight", "--json")

    payload = json.loads(result.output)
    names = {item["name"] for item in payload["checks"]}
    assert {
        "data directory",
        "docker daemon",
        "engagement",
        "scope entries",
        "scope binding",
        "scope window",
        "audit chain",
        "command log",
        "evidence manifest",
        "image",
        "disk space",
    } <= names
    assert all(item["ok"] for item in payload["checks"])


def test_preflight_fails_on_an_expired_scope(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    manager = EngagementManager(paths)
    manager.set_scope(
        "demo",
        manager.scope("demo").model_copy(
            update={"expires": utc_now() - timedelta(minutes=1)}
        ),
    )

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    assert _check(result, "scope window")["ok"] is False
    assert "scope window" in result.output or "scope window" in json.dumps(
        json.loads(result.output)
    )


def test_preflight_fails_on_a_tampered_evidence_file(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    source = paths.data_dir / "loot.txt"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("evidence", encoding="utf-8")
    store = EvidenceStore(paths.evidence_dir("demo"))
    entry = store.add(source)
    stored = store.path_for(entry)
    stored.chmod(0o600)
    stored.write_text("tampered", encoding="utf-8")

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    assert _check(result, "evidence manifest")["ok"] is False


def test_preflight_reads_the_findings_manifest(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "preflight", "--json")
    assert result.exit_code == 0, result.output
    assert _check(result, "findings")["ok"] is True


def test_preflight_fails_on_a_corrupt_findings_manifest(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    paths.findings_file("demo").write_text("{not json", encoding="utf-8")

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    assert _check(result, "findings")["ok"] is False


def test_preflight_fails_when_the_image_is_missing(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    cli.missing_images.add(engagement.image)

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    assert _check(result, "image")["ok"] is False


def test_preflight_fails_for_an_unknown_engagement(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "preflight", "--engagement", "nope", "--json")

    assert result.exit_code == 1
    assert _check(result, "engagement")["ok"] is False


def test_preflight_detects_a_broken_command_log(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    invoke(cli_runner, paths, "run", "whoami")
    log = paths.commands_file("demo")
    lines = log.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    payload["exit_code"] = 42
    log.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    result = invoke(cli_runner, paths, "preflight", "--json")

    assert result.exit_code == 1
    assert _check(result, "command log")["ok"] is False


def test_up_opens_the_shell_in_the_engagement_it_started(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    """`up other --shell` must not open a shell in whatever is current."""

    manager = EngagementManager(paths)
    manager.create(
        "first",
        name="First",
        scope=Scope(allowed=["10.10.20.5"], allowed_ports=[443]),
        uid=TEST_UID,
        gid=TEST_GID,
        set_current=False,
    )
    # `current` points at a different engagement than the one `up` targets.
    manager.create(
        "second",
        name="Second",
        scope=Scope(allowed=["10.10.20.6"], allowed_ports=[443]),
        uid=TEST_UID,
        gid=TEST_GID,
    )

    result = invoke(cli_runner, paths, "up", "first")

    assert result.exit_code == 0, result.output
    logs = [
        entry
        for entry in AuditLog(paths.engagement_audit_file("first")).read()
        if entry["event"] in ("shell.opened", "command.started")
    ]
    assert {entry["event"] for entry in logs} == {"shell.opened", "command.started"}


def test_up_starts_the_runner_and_opens_a_shell(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "up")

    assert result.exit_code == 0, result.output
    assert cli.called("create_container")
    assert cli.called("exec_interactive")
    assert "up.completed" in _events(paths)


def test_up_can_skip_the_shell(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "up", "--no-shell")

    assert result.exit_code == 0, result.output
    assert cli.called("create_container")
    assert not cli.called("exec_interactive")


def test_up_refuses_a_missing_image_without_build(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    cli.missing_images.add(engagement.image)

    result = invoke(cli_runner, paths, "up", "--no-shell")

    assert isinstance(result.exception, ImageError)
    assert not cli.called("create_container")


def test_up_builds_a_missing_image_only_when_asked(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    cli.missing_images.add(engagement.image)

    result = invoke(cli_runner, paths, "up", "--build", "--no-shell")

    assert result.exit_code == 0, result.output
    assert cli.called("build_image")
    assert cli.containers["haibox-demo"].running
    assert "image.built" in _events(paths)


def test_up_creates_the_engagement_when_one_is_asked_for(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner,
        paths,
        "up",
        "fresh",
        "--profile",
        "web-security",
        "--target",
        "10.10.20.7",
        "--no-shell",
    )

    assert result.exit_code == 0, result.output
    engagement = EngagementManager(paths).load("fresh")
    assert engagement.scope.allowed == ["10.10.20.7"]
    assert engagement.scope_hash
    assert cli.called("create_container")


def test_up_refuses_an_expired_scope_before_touching_the_runtime(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    manager = EngagementManager(paths)
    manager.set_scope(
        "demo",
        manager.scope("demo").model_copy(
            update={"expires": utc_now() - timedelta(minutes=1)}
        ),
    )

    result = invoke(cli_runner, paths, "up", "--no-shell")

    assert isinstance(result.exception, ScopeError)
    assert not cli.called("create_container")
    assert not cli.called("build_image")
