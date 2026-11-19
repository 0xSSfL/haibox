"""The scoped egress proxy through the CLI.

The proxy is a component of an engagement, so the CLI has to create it before
the runner, point the runner at it, and take it down with the engagement.
These tests use the fake runtime, so they need no Docker.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.engagement import EngagementManager
from haibox.paths import Paths
from tests.conftest import TEST_GID, TEST_UID, invoke
from tests.fakes import FakeRuntime


@pytest.fixture
def scoped_profile(paths: Paths) -> None:
    """Write a scoped profile into the configuration directory."""

    profiles = paths.config_dir / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    (profiles / "scoped.yaml").write_text(
        "api_version: haibox/v1\n"
        "name: scoped\n"
        "description: Scoped profile with the egress proxy.\n"
        "image: haibox/core:0.1.0\n"
        "status: active\n"
        "network: scoped\n"
        "resources:\n"
        "  cpus: 1.0\n"
        "  memory: 512m\n"
        "  pids_limit: 128\n"
        "capabilities: []\n"
        "environment: {}\n",
        encoding="utf-8",
    )


def _init(cli_runner: CliRunner, paths: Paths, *extra: str):
    return invoke(
        cli_runner,
        paths,
        "engagement",
        "init",
        "demo",
        "--target",
        "10.10.20.5",
        "--allowed-port",
        "443",
        "--uid",
        str(TEST_UID),
        "--gid",
        str(TEST_GID),
        *extra,
    )


def test_the_proxy_is_refused_without_the_scoped_network(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    result = _init(cli_runner, paths, "--egress-proxy")
    assert result.exit_code != 0
    assert "scoped" in str(result.exception)


def test_the_proxy_is_created_before_the_runner(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    result = _init(cli_runner, paths, "--egress-proxy", "--network", "scoped")
    assert result.exit_code == 0, result.output

    created = _init(cli_runner, paths, "--egress-proxy", "--network", "scoped")
    assert created.exit_code != 0  # the engagement already exists

    result = invoke(cli_runner, paths, "container", "create")
    assert result.exit_code == 0, result.output

    proxy_calls = cli.called("create_egress_proxy")
    assert len(proxy_calls) == 1
    spec = proxy_calls[0][0]
    assert spec.name == "haibox-egress-demo"
    assert spec.network == "haibox-demo-net"
    assert spec.egress_network == "haibox-demo-net-egress"

    # The proxy comes first: its container exists before the runner is made.
    names = [call for call, _ in cli.calls]
    assert names.index("create_egress_proxy") < names.index("create_container")
    assert "egress_network_create" in names
    assert "network_connect" in names


def test_the_engagement_network_exists_before_the_proxy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """Docker cannot attach a container to a network that does not exist."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0

    names = [call for call, _ in cli.calls]
    assert "ensure_network" in names
    assert names.index("ensure_network") < names.index("create_egress_proxy")


def test_the_runner_is_pointed_at_the_proxy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0

    spec = cli.called("create_container")[0][0]
    assert spec.environment["HTTP_PROXY"] == "http://haibox-egress-demo:3129"
    assert spec.environment["HTTPS_PROXY"] == "http://haibox-egress-demo:3129"
    assert spec.environment["NO_PROXY"] == ""
    assert spec.environment["ALL_PROXY"] == ""


def test_removing_the_runner_removes_the_proxy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0

    result = invoke(cli_runner, paths, "container", "rm", "--yes")
    assert result.exit_code == 0, result.output
    removed = [args[0] for call, args in cli.calls if call == "remove_container"]
    assert "haibox-demo" in removed
    assert "haibox-egress-demo" in removed


def test_destroying_the_engagement_removes_the_segment(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0

    result = invoke(cli_runner, paths, "engagement", "destroy", "--yes", "--force")
    assert result.exit_code == 0, result.output
    removed_networks = [args[0] for call, args in cli.calls if call == "egress_network_remove"]
    assert "haibox-demo-net-egress" in removed_networks


def test_an_engagement_without_the_proxy_has_no_proxy_variables(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    assert _init(cli_runner, paths).exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    spec = cli.called("create_container")[0][0]
    assert "HTTP_PROXY" not in spec.environment
    assert not cli.called("create_egress_proxy")


def test_a_scope_change_restarts_the_running_proxy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """The proxy reads the scope file once; a scope edit must reload it."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0

    proposed = paths.scope_file("demo").read_text(encoding="utf-8")
    narrowed = proposed.replace("10.10.20.5", "10.10.20.9")
    assert narrowed != proposed
    proposed_file = paths.data_dir / "proposed-scope.json"
    proposed_file.write_text(narrowed, encoding="utf-8")

    result = invoke(
        cli_runner,
        paths,
        "scope",
        "edit",
        "--file",
        str(proposed_file),
        "--yes",
    )
    assert result.exit_code == 0, result.output

    restarted = [args[0] for call, args in cli.calls if call == "restart_container"]
    assert "haibox-egress-demo" in restarted
    # The new scope was written before the restart, so the reloaded policy is
    # the operator's latest one.
    assert "10.10.20.9" in paths.scope_file("demo").read_text(encoding="utf-8")

    # The nftables allowlist is compiled once, at runner creation.  A scope
    # edit has to rewrite it too, or the network layer stays wider than the
    # matcher for the life of the bridge.
    applied = cli.called("apply_policy")
    assert applied, "the scope change did not rewrite the network policy"
    assert "10.10.20.9" in applied[-1][0].allowed
    assert cli.called("verify_policy")


def test_a_scope_change_without_a_proxy_does_not_touch_the_runtime(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    assert _init(cli_runner, paths).exit_code == 0
    proposed = paths.scope_file("demo").read_text(encoding="utf-8").replace(
        "10.10.20.5", "10.10.20.9"
    )
    proposed_file = paths.data_dir / "proposed-scope.json"
    proposed_file.write_text(proposed, encoding="utf-8")

    result = invoke(cli_runner, paths, "scope", "edit", "--file", str(proposed_file), "--yes")
    assert result.exit_code == 0, result.output
    assert not cli.called("restart_container")


def test_archiving_stops_the_runner_and_the_proxy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """Archiving revokes activity: an archived engagement must not keep scanning."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    assert invoke(cli_runner, paths, "container", "start").exit_code == 0
    cli.calls.clear()

    result = invoke(cli_runner, paths, "engagement", "archive")
    assert result.exit_code == 0, result.output

    stopped = [args[0] for call, args in cli.calls if call == "stop_container"]
    assert "haibox-egress-demo" in stopped
    assert "haibox-demo" in stopped


def test_archiving_works_with_a_legacy_workspace_quota(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """A recorded quota must not make an existing engagement unarchivable."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    manager = EngagementManager(paths)
    engagement = manager.load("demo")
    runtime = engagement.runtime.model_copy(update={"workspace_quota": "2g"})
    manager.save(engagement.model_copy(update={"runtime": runtime}))

    result = invoke(cli_runner, paths, "engagement", "archive")
    assert result.exit_code == 0, result.output
    assert manager.load("demo").status == "archived"


def test_a_stopped_proxy_is_not_started_by_a_scope_change(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """A scope edit must not silently re-enable an egress path."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    cli.stop_container("haibox-egress-demo")
    cli.calls.clear()

    proposed = paths.scope_file("demo").read_text(encoding="utf-8").replace(
        "10.10.20.5", "10.10.20.9"
    )
    proposed_file = paths.data_dir / "proposed-scope.json"
    proposed_file.write_text(proposed, encoding="utf-8")
    result = invoke(cli_runner, paths, "scope", "edit", "--file", str(proposed_file), "--yes")
    assert result.exit_code == 0, result.output
    assert not cli.called("restart_container")


def test_a_failed_policy_reload_stops_the_runner_and_is_recorded(
    cli_runner: CliRunner,
    paths: Paths,
    cli: FakeRuntime,
    scoped_profile: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stale, wider table must not keep running behind a tighter scope."""

    from haibox.errors import ContainerError

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    assert invoke(cli_runner, paths, "container", "start").exit_code == 0
    cli.calls.clear()

    def fail(*args: object, **kwargs: object) -> None:
        raise ContainerError("nft is unavailable")

    monkeypatch.setattr(cli, "apply_policy", fail)
    proposed = paths.scope_file("demo").read_text(encoding="utf-8").replace(
        "10.10.20.5", "10.10.20.9"
    )
    proposed_file = paths.data_dir / "proposed-scope.json"
    proposed_file.write_text(proposed, encoding="utf-8")

    result = invoke(cli_runner, paths, "scope", "edit", "--file", str(proposed_file), "--yes")
    assert result.exit_code != 0
    assert "haibox-demo" in [args[0] for args in cli.called("stop_container")]
    events = [
        entry["event"]
        for entry in AuditLog(paths.platform_audit_file()).read()
        if entry.get("engagement") == "demo"
    ]
    assert "scope.policy_reload_failed" in events
    assert "egress_proxy.reloaded" not in events


def test_starting_a_scoped_runner_reloads_the_network_policy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """A host reboot drops the table; starting the runner must restore it."""

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    cli.calls.clear()

    result = invoke(cli_runner, paths, "container", "start")
    assert result.exit_code == 0, result.output
    applied = cli.called("apply_policy")
    assert applied and "10.10.20.5" in applied[-1][0].allowed
    assert cli.called("verify_policy")

    cli.calls.clear()
    assert invoke(cli_runner, paths, "container", "restart").exit_code == 0
    assert cli.called("apply_policy")
    assert cli.called("verify_policy")


def test_starting_an_isolated_runner_does_not_touch_the_policy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    assert _init(cli_runner, paths).exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    cli.calls.clear()

    assert invoke(cli_runner, paths, "container", "start").exit_code == 0
    assert not cli.called("apply_policy")


def test_run_starts_a_scoped_runner_with_its_policy(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, scoped_profile: None
) -> None:
    """`haibox run` starts a stopped runner implicitly; the policy must load."""

    from haibox.runtime.base import ExecResult

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    cli.calls.clear()

    cli.exec_results.append(ExecResult(exit_code=0, stdout="hello\n", stderr=""))
    result = invoke(cli_runner, paths, "run", "echo", "hello")
    assert result.exit_code == 0, result.output
    assert cli.called("apply_policy")
    assert cli.called("verify_policy")


def test_a_scoped_runner_refuses_a_network_that_is_not_internal(
    cli_runner: CliRunner,
    paths: Paths,
    cli: FakeRuntime,
    scoped_profile: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bridge with a route off it must not carry a scoped runner."""

    from haibox.runtime.base import NetworkInfo

    assert _init(cli_runner, paths, "--egress-proxy", "--network", "scoped").exit_code == 0
    assert invoke(cli_runner, paths, "container", "create").exit_code == 0
    cli.calls.clear()

    def inspect(name: str) -> NetworkInfo:
        return NetworkInfo(
            id="0123456789abcdef",
            name=name,
            driver="bridge",
            internal=False,
            labels={"haibox.managed": "true"},
        )

    monkeypatch.setattr(cli, "network_inspect", inspect)
    result = invoke(cli_runner, paths, "container", "start")
    assert result.exit_code != 0
    assert "internal" in str(result.exception)
