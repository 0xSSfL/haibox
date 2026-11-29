"""Fail-closed VPN gateway state verification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.engagement import EngagementManager
from haibox.errors import VpnError
from haibox.models import Scope
from haibox.paths import Paths
from haibox.runtime.base import ContainerInfo, ExecResult
from haibox.runtime.vpn_spec import VpnGatewaySpec
from haibox.vpn import VpnStore
from haibox.vpn_gate import require_gateway, verify_gateway
from tests.conftest import TEST_GID, TEST_UID, invoke
from tests.fakes import FakeRuntime

WIREGUARD = """\
[Interface]
PrivateKey = private-key-placeholder
Address = 10.66.0.2/32

[Peer]
PublicKey = public-key-placeholder
Endpoint = vpn.example.test:51820
AllowedIPs = 0.0.0.0/0
"""


def _source(tmp_path: Path) -> Path:
    path = tmp_path / "wg.conf"
    path.write_text(WIREGUARD, encoding="utf-8")
    return path


def _ok(stdout: str) -> ExecResult:
    return ExecResult(exit_code=0, stdout=stdout, stderr="")


def _spec(tmp_path: Path) -> VpnGatewaySpec:
    return VpnGatewaySpec(
        profile_name="lab",
        vpn_type="wireguard",
        config_file=_source(tmp_path),
    )


def _add_gateway(cli: FakeRuntime, spec: VpnGatewaySpec) -> None:
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    cli.exec_results.extend(
        [
            _ok("5: wg0: <POINTOPOINT>"),
            _ok("default via 10.66.0.1 dev wg0"),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )


def _add_profile(runner: CliRunner, paths: Paths, tmp_path: Path) -> None:
    result = invoke(
        runner,
        paths,
        "vpn",
        "add",
        "lab",
        "--type",
        "wireguard",
        "--config",
        str(_source(tmp_path)),
    )
    assert result.exit_code == 0, result.output


def _create_engagement(paths: Paths, vpn_provider: str) -> None:
    EngagementManager(paths).create(
        "demo",
        scope=Scope(allowed=["10.10.20.5"]),
        vpn_provider=vpn_provider,
        uid=TEST_UID,
        gid=TEST_GID,
    )


def test_verify_missing_gateway_fails_closed(tmp_path: Path) -> None:
    cli = FakeRuntime()
    result = verify_gateway(cli, _spec(tmp_path))
    assert result.ready is False
    assert result.state == "absent"
    assert result.checks["running"] is False
    with pytest.raises(VpnError, match="not ready"):
        require_gateway(cli, _spec(tmp_path))


def test_verify_stopped_gateway_fails_closed(tmp_path: Path) -> None:
    cli = FakeRuntime()
    spec = _spec(tmp_path)
    cli.create_vpn_gateway(spec)
    result = verify_gateway(cli, spec)
    assert result.ready is False
    assert result.checks["running"] is False
    assert not cli.called("exec_capture")


def test_verify_foreign_or_wrong_profile_container_fails_closed(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    for labels in (
        {"haibox.managed": "false", "haibox.kind": "vpn-gateway", "haibox.vpn": "lab"},
        {"haibox.managed": "true", "haibox.kind": "runner", "haibox.vpn": "lab"},
        {"haibox.managed": "true", "haibox.kind": "vpn-gateway", "haibox.vpn": "other"},
    ):
        cli = FakeRuntime()
        cli.containers[spec.name] = ContainerInfo(
            id="foreign",
            name=spec.name,
            image=spec.image,
            state="running",
            status="Up",
            labels=labels,
        )
        result = verify_gateway(cli, spec)
        assert result.ready is False, labels
        assert not all(
            (result.checks["managed"], result.checks["gateway_kind"], result.checks["profile"])
        )


def test_verify_tunnel_probes(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    cli = FakeRuntime()
    _add_gateway(cli, spec)
    assert verify_gateway(cli, spec).ready is True

    cli = FakeRuntime()
    _add_gateway(cli, spec)
    cli.exec_results = [_ok("") for _ in cli.exec_results]
    result = verify_gateway(cli, spec)
    assert result.ready is False
    assert result.checks["tunnel_interface"] is False
    assert result.checks["routes"] is False
    assert result.checks["exit_ip"] is False


def test_verify_rejects_host_exit_ip_and_ipv6_leak(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    cli = FakeRuntime()
    _add_gateway(cli, spec)
    result = verify_gateway(cli, spec, host_public_ip="203.0.113.10")
    assert result.checks["no_host_exit_ip"] is False
    assert result.ready is False

    cli = FakeRuntime()
    _add_gateway(cli, spec)
    cli.exec_results[2] = _ok("default via fe80::1 dev eth0")
    result = verify_gateway(cli, spec)
    assert result.checks["ipv6_safe"] is False
    assert result.ready is False


def test_verify_runtime_probe_failure_is_not_a_pass(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    cli = FakeRuntime()
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    result = verify_gateway(cli, spec)
    assert result.ready is False
    assert result.details["verdict"] == "failed"


def test_vpn_up_fails_closed_when_the_tunnel_does_not_come_up(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, tmp_path: Path
) -> None:
    _add_profile(cli_runner, paths, tmp_path)
    result = invoke(cli_runner, paths, "vpn", "up", "lab")
    assert result.exit_code != 0
    assert "did not come up" in str(result.exception)
    assert "haibox-vpn-lab" in cli.containers  # left for diagnosis
    events = [entry["event"] for entry in AuditLog(paths.platform_audit_file()).read()]
    assert "vpn.gateway.failed" in events


def test_vpn_verify_and_status_report_the_verdict(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, tmp_path: Path
) -> None:
    _add_profile(cli_runner, paths, tmp_path)
    spec = VpnStore(paths).gateway_spec("lab")
    _add_gateway(cli, spec)

    result = invoke(cli_runner, paths, "vpn", "verify", "lab", "--json")
    assert result.exit_code == 0, result.output
    assert '"ready": true' in result.output

    # Requeue the probes for the next command on the same fake runtime.
    cli.exec_results.extend(
        [
            _ok("5: wg0: <POINTOPOINT>"),
            _ok("default via 10.66.0.1 dev wg0"),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )
    result = invoke(cli_runner, paths, "vpn", "status", "lab", "--json")
    assert result.exit_code == 0, result.output
    assert '"tunnel": "ready"' in result.output

    result = invoke(
        cli_runner,
        paths,
        "vpn",
        "verify",
        "lab",
        "--host-public-ip",
        "203.0.113.10",
    )
    assert result.exit_code == 1
    assert "FAIL no_host_exit_ip" in result.output


def test_require_vpn_gate_blocks_runner_when_profile_is_missing(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    _create_engagement(paths, "lab")
    result = invoke(cli_runner, paths, "run", "whoami")
    assert result.exit_code != 0
    assert "VPN profile not found" in str(result.exception)
    assert not cli.called("create_container")


def test_require_vpn_gate_blocks_runner_when_tunnel_is_not_proven(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, tmp_path: Path
) -> None:
    _add_profile(cli_runner, paths, tmp_path)
    spec = VpnStore(paths).gateway_spec("lab")
    cli.create_vpn_gateway(spec)  # created but not started
    _create_engagement(paths, "lab")
    result = invoke(cli_runner, paths, "run", "whoami")
    assert result.exit_code != 0
    assert "not ready" in str(result.exception)
    assert not cli.called("create_container")


def test_require_vpn_gate_allows_runner_with_a_proven_tunnel(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime, tmp_path: Path
) -> None:
    _add_profile(cli_runner, paths, tmp_path)
    spec = VpnStore(paths).gateway_spec("lab")
    _add_gateway(cli, spec)
    _create_engagement(paths, "lab")
    result = invoke(cli_runner, paths, "run", "whoami")
    assert result.exit_code == 0, result.output
    assert cli.called("create_container")


def test_preflight_checks_the_vpn_gate(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    _create_engagement(paths, "lab")
    result = invoke(cli_runner, paths, "preflight", "--json")
    assert result.exit_code == 1
    payload = json.loads(result.output)
    check = next(item for item in payload["checks"] if item["name"] == "vpn gateway")
    assert check["ok"] is False


def test_engagement_init_can_record_a_vpn_requirement(
    cli_runner: CliRunner, paths: Paths, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner,
        paths,
        "engagement",
        "init",
        "vpndemo",
        "--target",
        "10.10.20.5",
        "--require-vpn",
        "lab",
    )
    assert result.exit_code == 0, result.output
    assert "VPN requirement: lab" in result.output


def test_split_accepts_lab_routes_without_a_default_route(tmp_path: Path) -> None:
    spec = VpnGatewaySpec(
        profile_name="htb",
        vpn_type="openvpn",
        config_file=_source(tmp_path),
        mode="split",
        routes=("10.10.10.0/24", "10.129.0.0/16"),
    )
    cli = FakeRuntime()
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    cli.exec_results.extend(
        [
            _ok("tun0: <POINTOPOINT>"),
            _ok(
                "10.10.10.0/24 via 10.10.16.1 dev tun0\n"
                "10.129.0.0/16 via 10.10.16.1 dev tun0\n"
                "192.168.1.0/24 dev eth0 proto kernel scope link"
            ),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )
    result = verify_gateway(cli, spec)
    assert result.ready is True, result.details
    assert result.checks["routes"] is True


def test_split_rejects_a_lab_route_via_the_host_bridge(tmp_path: Path) -> None:
    spec = VpnGatewaySpec(
        profile_name="htb",
        vpn_type="openvpn",
        config_file=_source(tmp_path),
        mode="split",
        routes=("10.10.10.0/24",),
    )
    cli = FakeRuntime()
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    cli.exec_results.extend(
        [
            _ok("tun0: <POINTOPOINT>"),
            _ok("10.10.10.0/24 dev eth0 scope link"),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )
    result = verify_gateway(cli, spec)
    assert result.ready is False
    assert result.checks["routes"] is False
    assert "not via tunnel" in result.details["routes"]


def test_split_accepts_a_wider_tunnel_route(tmp_path: Path) -> None:
    spec = VpnGatewaySpec(
        profile_name="htb",
        vpn_type="openvpn",
        config_file=_source(tmp_path),
        mode="split",
        routes=("10.10.10.0/24",),
    )
    cli = FakeRuntime()
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    cli.exec_results.extend(
        [
            _ok("tun0: <POINTOPOINT>"),
            _ok("10.10.0.0/16 via 10.10.16.1 dev tun0"),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )
    assert verify_gateway(cli, spec).ready is True


def test_split_default_route_via_tunnel_satisfies_the_requirement(tmp_path: Path) -> None:
    spec = VpnGatewaySpec(
        profile_name="htb",
        vpn_type="openvpn",
        config_file=_source(tmp_path),
        mode="split",
        routes=("10.10.10.0/24",),
    )
    cli = FakeRuntime()
    cli.create_vpn_gateway(spec)
    cli.start_container(spec.name)
    cli.exec_results.extend(
        [
            _ok("tun0: <POINTOPOINT>"),
            _ok("default via 10.10.16.1 dev tun0"),
            _ok(""),
            _ok("203.0.113.10"),
        ]
    )
    assert verify_gateway(cli, spec).ready is True
