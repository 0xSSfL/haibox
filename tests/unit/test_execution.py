"""Execution gates and command recording (A2, A4, B7).

The fake runtime is used throughout: these tests cover the policy around a
command, not Docker itself.
"""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.engagement import EngagementManager
from haibox.errors import ScopeDeniedError, ScopeError
from haibox.paths import Paths
from haibox.runtime.base import ExecResult
from haibox.scope import scope_to_json
from haibox.utils.time import utc_now
from tests.conftest import invoke
from tests.fakes import FakeRuntime


def _commands(paths: Paths, engagement_id: str = "demo") -> CommandLog:
    return CommandLog(paths.commands_file(engagement_id))


def _audit(paths: Paths, engagement_id: str = "demo") -> AuditLog:
    return AuditLog(paths.engagement_audit_file(engagement_id))


def _events(paths: Paths, engagement_id: str = "demo") -> list[str]:
    return [entry["event"] for entry in _audit(paths, engagement_id).read()]


def test_run_records_a_command_linked_to_the_audit_chain(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    cli.exec_results.append(ExecResult(exit_code=0, stdout="ok\n", stderr=""))

    result = invoke(cli_runner, paths, "run", "--", "nmap", "-sV", "10.10.20.5:443")

    assert result.exit_code == 0, result.output
    log = _commands(paths)
    entries = log.read()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["engagement"] == "demo"
    assert entry["action_class"] == "enumerate"
    assert entry["exit_code"] == 0
    assert entry["argv"] == ["nmap", "-sV", "10.10.20.5:443"]
    assert entry["scope_decision"]["skipped"] is False
    assert entry["scope_decision"]["checked"][0]["allowed"] is True
    assert log.verify(_audit(paths)).valid

    audit_entries = [
        item for item in _audit(paths).read() if item["event"] == "command.executed"
    ]
    assert len(audit_entries) == 1
    assert audit_entries[0]["data"]["command_hash"] == entry["hash"]
    assert audit_entries[0]["data"]["command_id"] == entry["id"]


def test_audit_verify_checks_the_command_log(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    invoke(cli_runner, paths, "run", "whoami")

    result = invoke(cli_runner, paths, "audit", "verify", "--engagement", "demo")
    assert result.exit_code == 0, result.output
    assert "Command log valid" in result.output


def test_audit_commands_lists_the_entries(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    invoke(cli_runner, paths, "run", "whoami")

    result = invoke(cli_runner, paths, "audit", "commands")

    assert result.exit_code == 0, result.output
    assert "whoami" in result.output


def test_out_of_scope_target_blocks_the_command(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "run", "nmap", "8.8.8.8")

    assert isinstance(result.exception, ScopeDeniedError)
    assert "8.8.8.8" in str(result.exception)
    assert ScopeDeniedError.exit_code == 3
    assert not cli.called("exec_capture")
    assert "command.blocked" in _events(paths)
    assert _commands(paths).read() == []


def test_check_only_evaluates_without_running(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner,
        paths,
        "run",
        "--check-only",
        "--",
        "nmap",
        "-sV",
        "10.10.20.5:443",
    )

    assert result.exit_code == 0, result.output
    assert not cli.called("exec_capture")
    assert "command.checked" in _events(paths)
    assert _commands(paths).read() == []


def test_skip_scope_check_is_recorded(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner, paths, "run", "--skip-scope-check", "--", "nmap", "8.8.8.8"
    )

    assert result.exit_code == 0, result.output
    assert cli.called("exec_capture")
    assert "command.scope_check_skipped" in _events(paths)
    entry = _commands(paths).read()[-1]
    assert entry["scope_decision"]["skipped"] is True
    assert "8.8.8.8" in entry["argv"]


def test_exploit_class_requires_confirmation(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner, paths, "run", "--action-class", "exploit", "whoami", input_text="n\n"
    )

    assert result.exit_code == 1
    assert not cli.called("exec_capture")
    assert _commands(paths).read() == []

    result = invoke(
        cli_runner, paths, "run", "--action-class", "exploit", "whoami", input_text="y\n"
    )
    assert result.exit_code == 0, result.output
    assert cli.called("exec_capture")
    assert _commands(paths).read()[-1]["action_class"] == "exploit"


def test_action_class_is_recorded(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "run", "--action-class", "read_only", "whoami")

    assert result.exit_code == 0, result.output
    assert _commands(paths).read()[-1]["action_class"] == "read_only"


def test_shell_is_recorded_too(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "shell")

    assert result.exit_code == 0, result.output
    entries = _commands(paths).read()
    assert len(entries) == 1
    assert entries[0]["argv"] == ["/bin/bash"]
    assert entries[0]["scope_decision"]["skipped"] is True
    assert "shell.opened" in _events(paths)
    assert "shell.closed" in _events(paths)


def test_a_failing_command_is_still_recorded(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    cli.exec_results.append(ExecResult(exit_code=7, stdout="", stderr="boom\n"))

    result = invoke(cli_runner, paths, "run", "false")

    assert result.exit_code == 7
    entry = _commands(paths).read()[-1]
    assert entry["exit_code"] == 7


def test_expired_scope_refuses_to_start_a_runner(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    manager = EngagementManager(paths)
    expired = manager.scope("demo").model_copy(
        update={"expires": utc_now() - timedelta(minutes=1)}
    )
    manager.set_scope("demo", expired)

    result = invoke(cli_runner, paths, "run", "whoami")

    assert isinstance(result.exception, ScopeError)
    assert "expired" in str(result.exception)
    assert not cli.called("exec_capture")


def test_container_start_is_gated_by_the_scope(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    manager = EngagementManager(paths)
    unbound = manager.scope("demo").model_copy(update={"allowed": ["10.10.20.9"]})
    paths.scope_file("demo").write_text(scope_to_json(unbound), encoding="utf-8")

    result = invoke(cli_runner, paths, "container", "start", "demo")

    assert isinstance(result.exception, ScopeError)
    assert not cli.called("start_container")


def test_preflight_rejects_a_tampered_scope_before_the_runtime_is_asked(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    tampered = engagement.scope.model_copy(update={"allowed": ["10.0.0.0/8"]})
    paths.scope_file("demo").write_text(scope_to_json(tampered), encoding="utf-8")

    result = invoke(cli_runner, paths, "run", "whoami")

    assert isinstance(result.exception, ScopeError)
    assert not cli.called("exec_capture")
    assert cli.calls == [] or not cli.called("create_container")


@pytest.mark.parametrize("action_class", ["read_only", "enumerate", "vulnerability_check"])
def test_non_exploit_classes_do_not_prompt(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime, action_class: str
) -> None:
    result = invoke(cli_runner, paths, "run", "--action-class", action_class, "whoami")

    assert result.exit_code == 0, result.output

def test_starting_a_stopped_runner_revalidates_it_first(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    """`run` resumes a stopped runner, so it is a start path too."""

    invoke(cli_runner, paths, "container", "create", "demo")
    cli.containers["haibox-demo"] = dataclasses.replace(
        cli.containers["haibox-demo"], state="exited", status="Exited"
    )
    cli.calls.clear()

    result = invoke(cli_runner, paths, "run", "--", "whoami")

    assert result.exit_code == 0, result.output
    assert cli.called("reverify_container")
    # Revalidation must happen before the runner is started.
    names = [call[0] for call in cli.calls]
    assert names.index("reverify_container") < names.index("start_container")
    # And the start has to act on the ID that was verified: starting the name
    # again would let a re-pointed name separate the check from the start.
    started = [
        arg for call in cli.calls if call[0] == "start_container" for arg in call[1]
    ]
    verified = cli.containers["haibox-demo"].id
    assert started == [verified]
    assert verified != "haibox-demo"
