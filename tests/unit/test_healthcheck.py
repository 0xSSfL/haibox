"""Read-only container observability: stats sampling and uptime."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from haibox.runtime.base import ContainerInfo, parse_docker_timestamp
from tests.conftest import invoke


def _info(**overrides: object) -> ContainerInfo:
    values: dict[str, object] = {
        "id": "abc",
        "name": "haibox-demo",
        "image": "haibox/core:0.1.0",
        "state": "running",
        "status": "Up",
    }
    values.update(overrides)
    return ContainerInfo(**values)  # type: ignore[arg-type]


def test_uptime_is_derived_from_the_start_time() -> None:
    started = datetime.now(tz=UTC) - timedelta(minutes=5)

    info = _info(started_at=started.isoformat())

    assert info.uptime_seconds is not None
    assert 290 <= info.uptime_seconds <= 310


def test_uptime_is_absent_when_not_running() -> None:
    started = datetime.now(tz=UTC) - timedelta(minutes=5)

    assert _info(state="exited", started_at=started.isoformat()).uptime_seconds is None


def test_uptime_is_absent_for_the_docker_zero_timestamp() -> None:
    assert _info(started_at="0001-01-01T00:00:00Z").uptime_seconds is None


@pytest.mark.parametrize("value", ["", "not-a-time", "0001-01-01T00:00:00Z"])
def test_zero_and_garbage_timestamps_are_not_dates(value: str) -> None:
    assert parse_docker_timestamp(value) is None


def test_stats_command_renders_and_audits(prepared_paths, engagement, cli_runner, cli) -> None:
    cli.containers["haibox-demo"] = _info(name="haibox-demo")

    result = invoke(cli_runner, prepared_paths, "container", "stats", "demo")

    assert result.exit_code == 0, result.output
    assert "cpu_percent" in result.output
    assert cli.called("container_stats") == [("haibox-demo",)]


def test_stats_json_is_machine_readable(prepared_paths, engagement, cli_runner, cli) -> None:
    cli.containers["haibox-demo"] = _info(name="haibox-demo")

    result = invoke(cli_runner, prepared_paths, "--json", "container", "stats", "demo")

    assert result.exit_code == 0, result.output
    assert '"cpu_percent": 1.5' in result.output


def test_init_freezes_the_healthcheck_into_the_engagement(prepared_paths, cli_runner) -> None:
    result = invoke(
        cli_runner,
        prepared_paths,
        "engagement",
        "init",
        "healthy",
        "-t",
        "10.10.20.5",
        "--health-cmd",
        "curl -fsS http://127.0.0.1/",
        "--health-interval",
        "10s",
        "--health-retries",
        "4",
    )

    assert result.exit_code == 0, result.output
    import yaml

    data = yaml.safe_load((prepared_paths.engagement_file("healthy")).read_text())
    assert data["runtime"]["healthcheck"]["command"] == "curl -fsS http://127.0.0.1/"
    assert data["runtime"]["healthcheck"]["retries"] == 4


def test_init_rejects_an_invalid_healthcheck(prepared_paths, cli_runner) -> None:
    result = invoke(
        cli_runner,
        prepared_paths,
        "engagement",
        "init",
        "broken",
        "-t",
        "10.10.20.5",
        "--health-cmd",
        "true",
        "--health-interval",
        "0s",
    )

    assert result.exit_code == 1
    assert "invalid healthcheck" in str(result.exception)
    assert not prepared_paths.engagement_dir("broken").exists()


def test_ps_shows_the_health_column(prepared_paths, engagement, cli_runner, cli) -> None:
    cli.containers["haibox-demo"] = _info(name="haibox-demo", health="healthy")

    result = invoke(cli_runner, prepared_paths, "container", "ps")

    assert result.exit_code == 0, result.output
    assert "healthy" in result.output


def test_inspect_parses_the_health_status() -> None:
    from haibox.runtime.docker_cli import DockerCli

    parsed = DockerCli._parse_container(
        None,  # type: ignore[arg-type]
        {
            "Id": "a",
            "Name": "/haibox-demo",
            "Config": {"Image": "haibox/core:0.1.0"},
            "State": {"Status": "running", "Health": {"Status": "unhealthy"}},
        },
    )

    assert parsed.health == "unhealthy"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("Up 2 minutes (healthy)", "healthy"),
        ("Up 2 minutes (unhealthy)", "unhealthy"),
        ("Up 4 seconds (health: starting)", "starting"),
        ("Up 2 minutes", ""),
        ("Exited (0) 3 seconds ago", ""),
        ("Up 2 minutes (Paused)", ""),
    ],
)
def test_ps_parses_health_from_the_status_text(status: str, expected: str) -> None:
    from haibox.runtime.docker_cli import _health_from_status

    assert _health_from_status(status) == expected
