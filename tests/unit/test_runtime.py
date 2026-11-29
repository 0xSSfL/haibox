"""Docker CLI adapter tests using a scripted command runner."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from haibox.errors import ContainerError, RuntimeFailure, ScopeError
from haibox.models import (
    DockerSettings,
    Engagement,
    Healthcheck,
    NetworkProfile,
    NetworkSettings,
    Scope,
)
from haibox.paths import Paths
from haibox.runtime.base import ExecResult
from haibox.runtime.docker_cli import DockerCli
from haibox.runtime.spec import ContainerSpec
from haibox.runtime.vpn_spec import VpnGatewaySpec
from haibox.scope import scope_to_json
from tests.fakes import ScriptedRunner, process_fail, process_ok


@pytest.fixture
def spec(engagement: Engagement, paths: Paths) -> ContainerSpec:
    return ContainerSpec.from_engagement(engagement, paths)


def _scope_file(
    spec: ContainerSpec,
    allowed: list[str],
    *,
    excluded: list[str] | None = None,
    allowed_ports: list[int] | None = None,
):
    """Write a scope file next to the spec's own and return its path."""

    path = spec.scope_file.with_name(f"{spec.scope_file.stem}-variant.json")
    path.write_text(
        scope_to_json(
            Scope(
                allowed=allowed,
                excluded=excluded or [],
                allowed_ports=allowed_ports or [],
            )
        ),
        encoding="utf-8",
    )
    return path


def _policy_listing(
    engagement_id: str,
    bridge: str = "br-network-id",
    *,
    allowed: tuple[str, ...] = ("10.10.20.5",),
    allowed_ports: tuple[int, ...] = (443,),
    excluded: tuple[str, ...] = (),
) -> str:
    """A read-back listing of a healthy engagement table.

    Captured from a real ``nft list table`` after loading the generated ruleset
    inside ``unshare -rn`` (a user namespace with its own network namespace, so
    the host firewall is untouched).  nft canonicalises ``priority 0`` as
    ``priority filter`` and ``priority -10`` as ``priority filter - 10``; the
    listing keeps that canonical form so the parser is exercised against what
    the kernel actually prints.  The scope-derived lines are rendered from the
    same rule shape nft echoed, with the engagement's own address and port.
    """

    lines = [
        f"table inet haibox-{engagement_id} {{",
        "\tchain input {",
        "\t\ttype filter hook input priority filter - 10; policy accept;",
        f'\t\tiifname "{bridge}" drop comment "host-bound"',
        "\t}",
        "",
        "\tchain forward {",
        "\t\ttype filter hook forward priority filter; policy drop;",
        f'\t\tiifname != "{bridge}" oifname != "{bridge}" accept',
        f'\t\tct state established,related oifname "{bridge}" accept',
        f'\t\tiifname "{bridge}" oifname "{bridge}" accept comment "same-bridge"',
        '\t\tip daddr 127.0.0.0/8 drop comment "protected"',
        '\t\tip daddr 169.254.0.0/16 drop comment "protected"',
        '\t\tip daddr 169.254.169.254 drop comment "protected"',
        '\t\tip6 daddr ::1 drop comment "protected"',
        '\t\tip6 daddr fe80::/10 drop comment "protected"',
    ]
    for entry in excluded:
        family = "ip6" if ":" in entry else "ip"
        lines.append(f'\t\t{family} daddr {entry} drop comment "excluded"')
    for entry in allowed:
        family = "ip6" if ":" in entry else "ip"
        if allowed_ports:
            for port in allowed_ports:
                lines.append(
                    f'\t\t{family} daddr {entry} tcp dport {port} accept '
                    f'comment "allowed:{port}/tcp"'
                )
                lines.append(
                    f'\t\t{family} daddr {entry} udp dport {port} accept '
                    f'comment "allowed:{port}/udp"'
                )
        else:
            lines.append(f'\t\t{family} daddr {entry} accept comment "allowed"')
    lines.extend(["\t}", "}", ""])
    return "\n".join(lines)


def _cli(
    handler,
    *,
    settings: DockerSettings | None = None,
    network_profile: NetworkProfile = "isolated",
) -> tuple[DockerCli, ScriptedRunner]:
    runner = ScriptedRunner(handler)
    return (
        DockerCli(
            settings or DockerSettings(context="haibox"),
            network_profile=network_profile,
            runner=runner,
        ),
        runner,
    )


def _health_payload(health) -> dict[str, Any]:
    if health is None:
        return {}
    units = {"s": 1_000_000_000, "m": 60_000_000_000, "h": 3_600_000_000_000}

    def ns(value: str) -> int:
        return int(value[:-1]) * units[value[-1].lower()]

    return {
        "Test": ["CMD-SHELL", health.command],
        "Interval": ns(health.interval),
        "Timeout": ns(health.timeout),
        "Retries": health.retries,
        "StartPeriod": ns(health.start_period),
    }


def _payload(spec: ContainerSpec, *, container_id: str = "a" * 64) -> dict[str, Any]:
    return {
        "Id": container_id,
        "Name": f"/{spec.name}",
        "Created": "2026-01-01T00:00:00Z",
        "Config": {
            "Image": spec.image,
            "User": f"{spec.uid}:{spec.gid}",
            "Labels": dict(spec.labels),
            "Healthcheck": _health_payload(spec.healthcheck),
        },
        "HostConfig": {
            "Privileged": False,
            "ReadonlyRootfs": True,
            "NetworkMode": spec.network,
            "PidMode": "",
            "IpcMode": "private",
            "Devices": [],
            "Binds": None,
            "PortBindings": {},
            "RestartPolicy": {"Name": "no"},
            "AutoRemove": False,
            "CapDrop": ["ALL"],
            "CapAdd": list(spec.capabilities),
            "SecurityOpt": ["no-new-privileges:true"],
            "Tmpfs": {"/tmp": "rw,noexec", "/run": "rw,noexec"},
        },
        "Mounts": [
            {
                "Type": "bind",
                "Source": str(spec.workspace),
                "Destination": "/workspace",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": str(spec.scope_file),
                "Destination": "/etc/haibox/scope.json",
                "RW": False,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/resolv.conf",
                "Destination": "/etc/resolv.conf",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/hostname",
                "Destination": "/etc/hostname",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/hosts",
                "Destination": "/etc/hosts",
                "RW": True,
            },
            {"Type": "tmpfs", "Source": "", "Destination": "/dev/shm", "RW": True},
        ],
    }


@pytest.fixture
def gateway_spec(tmp_path) -> VpnGatewaySpec:
    config = tmp_path / "vpn.conf"
    config.write_text(
        "[Interface]\nPrivateKey = test\n"
        "[Peer]\nPublicKey = test\nEndpoint = vpn.example.test:51820\n",
        encoding="utf-8",
    )
    return VpnGatewaySpec(
        profile_name="lab",
        vpn_type="wireguard",
        config_file=config,
    )


def _gateway_payload(
    spec: VpnGatewaySpec, *, container_id: str = "b" * 64
) -> dict[str, Any]:
    return {
        "Id": container_id,
        "Name": f"/{spec.name}",
        "Created": "2026-01-01T00:00:00Z",
        "Config": {
            "Image": spec.image,
            "User": "0:0",
            "Labels": {
                "haibox.managed": "true",
                "haibox.kind": "vpn-gateway",
                "haibox.vpn": spec.profile_name,
            },
        },
        "HostConfig": {
            "Privileged": False,
            "ReadonlyRootfs": True,
            "NetworkMode": spec.network,
            "PidMode": "",
            "IpcMode": "private",
            "Binds": None,
            "PortBindings": {},
            "RestartPolicy": {"Name": "no"},
            "AutoRemove": False,
            "CapDrop": ["ALL"],
            "CapAdd": ["CAP_NET_ADMIN"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Devices": [
                {
                    "PathOnHost": "/dev/net/tun",
                    "PathInContainer": "/dev/net/tun",
                    "CgroupPermissions": "rwm",
                }
            ],
            "Tmpfs": {"/tmp": "rw", "/run": "rw"},
        },
        "Mounts": [
            {
                "Type": "bind",
                "Source": str(spec.config_file),
                "Destination": "/config/vpn.conf",
                "RW": False,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/resolv.conf",
                "Destination": "/etc/resolv.conf",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/hostname",
                "Destination": "/etc/hostname",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": f"/var/lib/docker/containers/{container_id}/hosts",
                "Destination": "/etc/hosts",
                "RW": True,
            },
            {"Type": "tmpfs", "Source": "", "Destination": "/dev/shm", "RW": True},
        ],
    }


def _vpn_network_payload(
    name: str = "haibox-vpn-lab-net",
    *,
    vpn_name: str = "lab",
    internal: bool = False,
    kind: str = "vpn-network",
) -> str:
    return json.dumps(
        {
            "Id": "vpn-network-id",
            "Name": name,
            "Driver": "bridge",
            "Internal": internal,
            "Labels": {
                "haibox.managed": "true",
                "haibox.kind": kind,
                "haibox.vpn": vpn_name,
            },
        }
    )


def _scope_hash(spec: ContainerSpec) -> str:
    """The hash the CLI computes after it validates the scope."""

    from haibox.scope import compute_scope_hash, load_scope

    return compute_scope_hash(load_scope(spec.scope_file))


def _network_payload(
    name: str = "haibox-demo-net",
    *,
    engagement_id: str | None = "demo",
    internal: bool = True,
    managed: bool = True,
    gateway_mode: str | None = "isolated",
    gateway: str | None = None,
    network_profile: str | None = None,
    network_id: str = "network-id",
) -> str:
    labels: dict[str, str] = {}
    if managed:
        labels["haibox.managed"] = "true"
    if engagement_id:
        labels["haibox.engagement"] = engagement_id
    if network_profile:
        labels["haibox.network-profile"] = network_profile
    options: dict[str, str] = {}
    if gateway_mode:
        options["com.docker.network.bridge.gateway_mode_ipv4"] = gateway_mode
        options["com.docker.network.bridge.gateway_mode_ipv6"] = gateway_mode
    ipam: dict[str, Any] = {"Driver": "default", "Options": {}, "Config": []}
    if gateway:
        ipam["Config"] = [{"Subnet": "172.19.0.0/16", "Gateway": gateway}]
    return json.dumps(
        {
            "Id": network_id,
            "Name": name,
            "Driver": "bridge",
            "Internal": internal,
            "Labels": labels,
            "Options": options,
            "IPAM": ipam,
        }
    )


def test_base_args_use_context_or_host() -> None:
    context_cli = DockerCli(DockerSettings(context="haibox"), runner=ScriptedRunner())
    assert context_cli.base_args == ["docker", "--context", "haibox"]

    host_cli = DockerCli(
        DockerSettings(context=None, host="unix:///var/run/docker.sock"),
        runner=ScriptedRunner(),
    )
    assert host_cli.base_args == ["docker", "--host", "unix:///var/run/docker.sock"]


def test_ensure_available_requires_docker_cli() -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok())
    cli.runner = ScriptedRunner(which=None)
    with pytest.raises(RuntimeFailure):
        cli.ensure_available()


def test_ensure_available_checks_the_context() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "context" in args:
            return process_fail("context not found")
        return process_ok("29.0")

    cli, _ = _cli(handler)
    with pytest.raises(RuntimeFailure) as excinfo:
        cli.ensure_available()
    assert "not available" in str(excinfo.value)


def test_ensure_available_returns_the_server_version() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "context" in args:
            return process_ok("{}")
        return process_ok("29.0\n")

    cli, _ = _cli(handler)
    assert cli.ensure_available() == "29.0"


def test_ensure_available_reports_daemon_failure() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "context" in args:
            return process_ok("{}")
        return process_fail("cannot connect")

    cli, _ = _cli(handler)
    with pytest.raises(RuntimeFailure):
        cli.ensure_available()


def test_network_create_is_internal_and_labeled() -> None:
    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload()) if created else process_fail("not found")
        if "network" in args and "create" in args:
            created = True
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    cli.network_create("haibox-demo-net", "demo")
    create = next(call for call in runner.calls if "create" in call)
    assert "--internal" in create
    assert "--label" in create
    assert "haibox.managed=true" in create
    assert "haibox.engagement=demo" in create
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in create
    assert "com.docker.network.bridge.gateway_mode_ipv6=isolated" in create


def test_legacy_internal_profile_is_rejected() -> None:
    with pytest.raises(ValidationError):
        NetworkSettings(profile="internal")


def test_existing_network_without_isolated_profile_is_refused() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(_network_payload(gateway_mode=None)),
    )
    with pytest.raises(ContainerError, match="isolated gateway profile"):
        cli.network_create("haibox-demo-net", "demo")


def test_isolated_network_with_a_host_gateway_is_refused() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(_network_payload(gateway="172.19.0.1")),
    )
    with pytest.raises(ContainerError, match="host gateway"):
        cli.network_create("haibox-demo-net", "demo")


def test_network_inspect_reports_gateway_profile() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(
            _network_payload(gateway="172.19.0.1")
        ),
    )
    info = cli.network_inspect("haibox-demo-net")
    assert info.gateway_mode_ipv4 == "isolated"
    assert info.gateway_mode_ipv6 == "isolated"
    assert info.gateway == "172.19.0.1"


def test_existing_managed_network_is_reused() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload())
        return process_fail("should not create")

    cli, runner = _cli(handler)
    cli.network_create("haibox-demo-net", "demo")
    assert not any("create" in call for call in runner.calls)


def test_unmanaged_network_is_refused() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(_network_payload(managed=False)),
    )
    with pytest.raises(ContainerError):
        cli.network_create("haibox-demo-net", "demo")


def test_network_owned_by_another_engagement_is_refused() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(_network_payload(engagement_id="other")),
    )
    with pytest.raises(ContainerError):
        cli.network_create("haibox-demo-net", "demo")


def test_non_internal_network_is_refused() -> None:
    cli, _ = _cli(
        lambda args, kwargs: process_ok(_network_payload(internal=False)),
    )
    with pytest.raises(ContainerError):
        cli.network_create("haibox-demo-net", "demo")


def test_network_exists_handles_none() -> None:
    cli, runner = _cli(lambda args, kwargs: process_fail("unexpected"))
    assert cli.network_exists("none")
    assert runner.calls == []


def test_scoped_network_create_is_internal_and_labeled() -> None:
    """A scoped network must have no default route, like an isolated one."""

    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload(network_profile="scoped", internal=True))
                if created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            created = True
            return process_ok()
        return process_fail("unexpected")

    # Global config says isolated; the engagement asks for scoped.
    cli, runner = _cli(handler, network_profile="isolated")
    cli.network_create("haibox-demo-net", "demo", network_profile="scoped")
    create = next(call for call in runner.calls if "network" in call and "create" in call)
    assert "--internal" in create
    assert "haibox.network-profile=scoped" in create
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in create


def test_a_non_internal_scoped_network_is_refused() -> None:
    """Without --internal the runner would have a default route to the host."""

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=False))
        return process_fail("unexpected")

    cli, _ = _cli(handler, network_profile="scoped")
    with pytest.raises(ContainerError, match="is not an internal network"):
        cli.network_create("haibox-demo-net", "demo", network_profile="scoped")


def test_create_container_uses_the_spec_profile_not_global_config(
    spec: ContainerSpec,
) -> None:
    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    created = False
    network_created = False
    payload = _payload(scoped_spec)

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created, network_created
        del kwargs
        if args and args[0] == "nft":
            if "list" in args:
                return process_ok(_policy_listing("demo"))
            return process_ok()
        if "network" in args and "inspect" in args:
            if not network_created:
                return process_fail("not found")
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            if not created:
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            created = True
            return process_ok("container-id\n")
        return process_fail("unexpected")

    # Global config says isolated; the engagement snapshot says scoped.
    cli, runner = _cli(handler, network_profile="isolated")
    assert cli.create_container(scoped_spec) == "container-id"
    network_create = next(call for call in runner.calls if "network" in call and "create" in call)
    assert "haibox.network-profile=scoped" in network_create
    assert "--internal" in network_create
    assert any(call[-3:] == ["nft", "-f", "-"] for call in runner.calls)


def test_scoped_container_fails_closed_without_a_bridge(spec: ContainerSpec) -> None:
    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    network_created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal network_created
        del kwargs
        if args and args[0] == "nft":
            return process_ok()
        if "network" in args and "inspect" in args:
            if not network_created:
                return process_fail("not found")
            return process_ok(
                _network_payload(network_profile="scoped", internal=True, network_id="")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            return process_fail("not found")
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")
    with pytest.raises(ContainerError, match="does not expose a bridge interface"):
        cli.create_container(scoped_spec)
    assert not any(
        "create" in call and "--read-only" in call for call in runner.calls
    )


def test_reverify_container_does_not_touch_the_policy_for_an_isolated_runner(
    spec: ContainerSpec,
) -> None:
    attached = _payload(spec)
    attached["NetworkSettings"] = {"Networks": {spec.network: {"NetworkID": "network-id"}}}

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_fail("unexpected")

    cli, runner = _cli(handler)

    cli.reverify_container(spec)

    # An isolated runner has no engagement table to re-apply.
    assert not any(call[:1] == ["nft"] for call in runner.calls)
    assert not any("network" in call for call in runner.calls)


def test_reverify_container_refuses_an_extra_attachment(spec: ContainerSpec) -> None:
    """An extra network is another way out of the engagement boundary."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    attached = _payload(scoped_spec)
    attached["NetworkSettings"] = {
        "Networks": {
            scoped_spec.network: {"NetworkID": "network-id"},
            "haibox-platform": {"NetworkID": "platform-id"},
        }
    }

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_ok()

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ContainerError, match="attached to"):
        cli.reverify_container(scoped_spec, scope_hash=_scope_hash(scoped_spec))
    assert not any(call[:1] == ["nft"] for call in runner.calls)


def test_reverify_container_refuses_a_scope_that_changed_after_validation(
    spec: ContainerSpec,
) -> None:
    """The caller validates one scope; the adapter must not apply another."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    attached = _payload(scoped_spec)
    attached["NetworkSettings"] = {
        "Networks": {scoped_spec.network: {"NetworkID": "network-id"}}
    }

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_ok()

    cli, _runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ScopeError, match="changed after it was validated"):
        cli.reverify_container(scoped_spec, scope_hash="f" * 64)


def test_reverify_container_requires_a_validated_scope_hash(
    spec: ContainerSpec,
) -> None:
    """A scoped revalidation without the validated hash could apply any scope."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    attached = _payload(scoped_spec)
    attached["NetworkSettings"] = {
        "Networks": {scoped_spec.network: {"NetworkID": "network-id"}}
    }

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ScopeError, match="requires the hash"):
        cli.reverify_container(scoped_spec)
    assert not any(call[:1] == ["nft"] for call in runner.calls)


def test_reverify_container_refuses_container_network_sharing(
    spec: ContainerSpec,
) -> None:
    """`container:<id>` mode reports no networks; it is not a `none` runner."""

    none_spec = dataclasses.replace(spec, network="none", network_profile="none")
    shared = _payload(none_spec)
    shared["HostConfig"]["NetworkMode"] = "container:abc123"
    shared["NetworkSettings"] = {"Networks": {}}

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([shared]))
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="none")

    with pytest.raises(ContainerError, match="network mode"):
        cli.reverify_container(none_spec)
    assert not any("start" in call for call in runner.calls)


def test_reverify_container_refuses_a_recreated_network(spec: ContainerSpec) -> None:
    """A bridge re-created under the same name is not the one the runner is on."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    attached = _payload(scoped_spec)
    attached["NetworkSettings"] = {
        "Networks": {scoped_spec.network: {"NetworkID": "old-network-id"}}
    }

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(
                _network_payload(network_profile="scoped", internal=True, network_id="new-id")
            )
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ContainerError, match="now resolves to"):
        cli.reverify_container(scoped_spec, scope_hash=_scope_hash(scoped_spec))
    assert not any(call[:1] == ["nft"] for call in runner.calls)


def test_reverify_container_returns_the_identity_it_verified(spec: ContainerSpec) -> None:
    attached = _payload(spec)
    attached["NetworkSettings"] = {"Networks": {spec.network: {"NetworkID": "n"}}}

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([attached]))
        return process_fail("unexpected")

    cli, _runner = _cli(handler)

    assert cli.reverify_container(spec) == "a" * 64


def test_reverify_container_refuses_a_missing_container(spec: ContainerSpec) -> None:
    """A missing container must not trigger a policy write before `start` fails."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_fail("not found")
        return process_ok()

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ContainerError, match="does not exist"):
        cli.reverify_container(scoped_spec)
    assert not any(call[:1] == ["nft"] for call in runner.calls)


def test_reverify_container_rechecks_the_policy_of_an_existing_runner(
    spec: ContainerSpec,
) -> None:
    """A scope re-bound while the runner was stopped must not be inherited."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    listing = _policy_listing("demo").replace(
        "hook forward priority filter; policy drop;",
        "hook forward priority filter; policy accept;",
    )

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            return process_ok(listing) if "list" in args else process_ok()
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "inspect" in args:
            attached = _payload(scoped_spec)
            attached["NetworkSettings"] = {
                "Networks": {scoped_spec.network: {"NetworkID": "network-id"}}
            }
            return process_ok(json.dumps([attached]))
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(RuntimeFailure, match="does not default to drop"):
        cli.reverify_container(scoped_spec, scope_hash=_scope_hash(scoped_spec))
    assert any(call[0] == "nft" for call in runner.calls)
    assert not any("start" in call for call in runner.calls)


def test_reverify_container_refuses_a_foreign_container(spec: ContainerSpec) -> None:
    """A runner revalidation must never re-apply policy for someone else."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")

    foreign = _payload(spec)
    foreign["Config"]["Labels"] = {"haibox.managed": "false"}

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps([foreign]))
        return process_ok()

    cli, runner = _cli(handler, network_profile="scoped")

    with pytest.raises(ContainerError, match="haibox.managed=true"):
        cli.reverify_container(scoped_spec)
    assert not any(call[:1] == ["nft"] for call in runner.calls)


def test_scoped_runner_is_refused_when_the_policy_does_not_verify(
    spec: ContainerSpec,
) -> None:
    """A table that loaded but does not default to drop must abort creation."""

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    listing = _policy_listing("demo").replace(
        "hook forward priority filter; policy drop;",
        "hook forward priority filter; policy accept;",
    )

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            if "list" in args:
                # Loaded, but the forward chain accepts by default.
                return process_ok(listing)
            return process_ok()
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")
    with pytest.raises(RuntimeFailure, match="does not default to drop"):
        cli.create_container(scoped_spec)
    assert not any("create" in call and "--read-only" in call for call in runner.calls)


def test_scoped_runner_is_refused_for_a_hostname_scope(spec: ContainerSpec) -> None:
    """Defect: a name scope produced a runner that enforced nothing.

    ``NftablesPolicy._parse_entry`` returned ``("skip", "")`` for a host name
    and the generator emitted a *comment* in place of a rule, so a scope of
    ``["example.com"]`` created a scoped runner with no allowlist at all while
    the operator read the scope file as fully authorized.  Creation must fail
    before any container exists.
    """

    scoped_spec = dataclasses.replace(
        spec, network_profile="scoped", scope_file=_scope_file(spec, ["example.com"])
    )
    applied: list[list[str]] = []

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            applied.append(args)
            return process_ok(_policy_listing("demo"))
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")
    with pytest.raises(ScopeError, match="cannot be enforced at the network layer"):
        cli.create_container(scoped_spec)
    # Fail closed before touching the kernel or creating anything.
    assert applied == [], "a ruleset was sent to nft for an unenforceable scope"
    assert not any(
        "create" in call and "--read-only" in call for call in runner.calls
    )


def test_scoped_runner_is_refused_for_a_hostname_exclusion(spec: ContainerSpec) -> None:
    """A name exclusion enforces nothing, so it must not pass as enforced."""

    scoped_spec = dataclasses.replace(
        spec,
        network_profile="scoped",
        scope_file=_scope_file(spec, ["10.10.20.0/24"], excluded=["evil.example"]),
    )

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            return process_ok(_policy_listing("demo"))
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")
    with pytest.raises(ScopeError, match="evil.example"):
        cli.create_container(scoped_spec)
    assert not any("create" in call and "--read-only" in call for call in runner.calls)


def test_scoped_verification_checks_the_scope_not_just_the_table(
    spec: ContainerSpec,
) -> None:
    """Defect: verification ran against an empty scope and could not see the
    allowlist.  The applied table's allowlist must match the engagement scope.
    """

    scoped_spec = dataclasses.replace(spec, network_profile="scoped")
    # Loaded and structurally healthy, but the allowlist names another address.
    listing = _policy_listing(
        "demo", allowed=("203.0.113.9",), allowed_ports=(443,)
    )

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            if "list" in args:
                return process_ok(listing)
            return process_ok()
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="scoped", internal=True))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="scoped")
    with pytest.raises(
        RuntimeFailure, match=r"the scope entry '10\.10\.20\.5' is not accepted"
    ):
        cli.create_container(scoped_spec)
    assert not any("create" in call and "--read-only" in call for call in runner.calls)


def test_network_remove_cleans_up_scoped_policy_before_the_network() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            return process_ok()
        if "network" in args and "inspect" in args:
            return process_ok(
                _network_payload(network_profile="scoped", internal=False)
            )
        if "network" in args and "rm" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="isolated")
    cli.network_remove("haibox-demo-net")
    nft_index = next(
        index for index, call in enumerate(runner.calls) if call and call[0] == "nft"
    )
    rm_index = next(
        index
        for index, call in enumerate(runner.calls)
        if "network" in call and "rm" in call
    )
    assert nft_index < rm_index


def test_network_remove_propagates_policy_cleanup_failure() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            return process_fail("permission denied")
        if "network" in args and "inspect" in args:
            return process_ok(
                _network_payload(network_profile="scoped", internal=False)
            )
        if "network" in args and "rm" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="isolated")
    with pytest.raises(RuntimeFailure, match="permission denied"):
        cli.network_remove("haibox-demo-net")
    assert not any("network" in call and "rm" in call for call in runner.calls)


def test_network_remove_skips_policy_for_an_isolated_network() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if args and args[0] == "nft":
            return process_fail("nft should not be called")
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload(network_profile="isolated"))
        if "network" in args and "rm" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler, network_profile="isolated")
    cli.network_remove("haibox-demo-net")
    assert not any(call and call[0] == "nft" for call in runner.calls)


@pytest.fixture
def spec_with_healthcheck(spec: ContainerSpec) -> ContainerSpec:
    return dataclasses.replace(
        spec,
        healthcheck=Healthcheck(
            command="curl -fsS http://127.0.0.1/",
            interval="10s",
            timeout="2s",
            retries=4,
            start_period="15s",
        ),
    )


def test_create_container_verifies_the_security_shape(spec: ContainerSpec) -> None:
    created = False
    network_created = False
    payload = _payload(spec)

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created, network_created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            if not created:
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            created = True
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    assert cli.create_container(spec) == "container-id"
    create = next(
        call for call in runner.calls if "create" in call and "--read-only" in call
    )
    assert "--read-only" in create
    assert "--cap-drop" in create
    assert "--security-opt" in create
    assert "--user" in create


def test_create_container_rejects_an_existing_container(spec: ContainerSpec) -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(_payload(spec))))
    with pytest.raises(ContainerError) as excinfo:
        cli.create_container(spec)
    assert "already exists" in str(excinfo.value)


def test_failed_verification_removes_the_container(spec: ContainerSpec) -> None:
    created = False
    network_created = False
    payload = _payload(spec)
    payload["HostConfig"]["Privileged"] = True

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created, network_created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            if not created:
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            created = True
            return process_ok("container-id\n")
        if "rm" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    with pytest.raises(ContainerError) as excinfo:
        cli.create_container(spec)
    assert "privileged" in str(excinfo.value)
    assert any("rm" in call and "--force" in call for call in runner.calls)


def test_verification_accepts_docker_managed_mounts(spec: ContainerSpec) -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(_payload(spec))))
    cli._verify_created_container(spec)


def test_verification_accepts_docker_normalised_capabilities(
    spec: ContainerSpec,
) -> None:
    payload = _payload(spec)
    payload["HostConfig"]["CapAdd"] = [
        f"CAP_{capability}" for capability in spec.capabilities
    ]
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    cli._verify_created_container(spec)


def test_verification_rejects_unexpected_mounts(spec: ContainerSpec) -> None:
    payload = _payload(spec)
    payload["Mounts"].append(
        {"Type": "bind", "Source": "/", "Destination": "/host", "RW": True}
    )
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    with pytest.raises(ContainerError) as excinfo:
        cli._verify_created_container(spec)
    assert "unexpected mount" in str(excinfo.value)


def test_verification_rejects_image_declared_volumes(spec: ContainerSpec) -> None:
    payload = _payload(spec)
    payload["Mounts"].append(
        {
            "Type": "volume",
            "Name": "anonymous",
            "Source": "/var/lib/docker/volumes/anonymous/_data",
            "Destination": "/var/lib/postgresql/data",
            "RW": True,
        }
    )
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    with pytest.raises(ContainerError) as excinfo:
        cli._verify_created_container(spec)
    assert "VOLUME" in str(excinfo.value)


def test_verification_rejects_a_writable_scope_file(spec: ContainerSpec) -> None:
    payload = _payload(spec)
    payload["Mounts"][1]["RW"] = True
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    with pytest.raises(ContainerError) as excinfo:
        cli._verify_created_container(spec)
    assert "read-only" in str(excinfo.value)


@pytest.mark.parametrize(
    ("mutator", "message"),
    [
        (lambda payload: payload["Config"].__setitem__("User", "0:0"), "user"),
        (
            lambda payload: payload["HostConfig"].__setitem__(
                "PortBindings", {"80/tcp": [{"HostPort": "80"}]}
            ),
            "ports",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__("Binds", ["/:/host"]),
            "bind mounts",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__("Devices", [{}]),
            "devices",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__("PidMode", "host"),
            "PID",
        ),
    ],
)
def test_verification_rejects_weakened_shapes(
    spec: ContainerSpec, mutator, message: str
) -> None:
    payload = _payload(spec)
    mutator(payload)
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    with pytest.raises(ContainerError) as excinfo:
        cli._verify_created_container(spec)
    assert message.lower() in str(excinfo.value).lower()


def test_managed_label_is_required_for_lifecycle_operations(spec: ContainerSpec) -> None:
    payload = _payload(spec)
    payload["Config"]["Labels"] = {}
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    for operation in (
        lambda: cli.start_container(spec.name),
        lambda: cli.stop_container(spec.name),
        lambda: cli.restart_container(spec.name),
        lambda: cli.remove_container(spec.name),
    ):
        with pytest.raises(ContainerError):
            operation()


def test_start_stop_restart_and_remove(spec: ContainerSpec) -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps(_payload(spec)))
        return process_ok()

    cli, runner = _cli(handler)
    cli.start_container(spec.name)
    cli.stop_container(spec.name)
    cli.restart_container(spec.name)
    cli.remove_container(spec.name, force=True)
    assert any("start" in call for call in runner.calls)
    assert any("stop" in call for call in runner.calls)
    assert any("restart" in call for call in runner.calls)
    assert any(
        "rm" in call and "--force" in call and "--volumes" in call
        for call in runner.calls
    )


def test_list_containers_parses_json_lines() -> None:
    line = json.dumps(
        {
            "ID": "abc",
            "Names": "haibox-demo",
            "Image": "haibox/web-security:0.1.0",
            "State": "running",
            "Status": "Up",
            "Labels": "haibox.managed=true,haibox.engagement=demo",
            "CreatedAt": "2026-01-01",
        }
    )
    cli, _ = _cli(lambda args, kwargs: process_ok(line + "\n"))
    containers = cli.list_containers()
    assert len(containers) == 1
    assert containers[0].name == "haibox-demo"
    assert containers[0].running
    assert containers[0].engagement == "demo"


def test_container_logs_and_tail_validation(spec: ContainerSpec) -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            return process_ok(json.dumps(_payload(spec)))
        return process_ok("line\n")

    cli, _ = _cli(handler)
    assert cli.container_logs(spec.name, tail=5) == "line\n"
    with pytest.raises(ContainerError):
        cli.container_logs(spec.name, tail=0)


def test_exec_capture_requires_a_running_managed_container(spec: ContainerSpec) -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            payload = _payload(spec)
            payload["State"] = {"Status": "exited"}
            return process_ok(json.dumps(payload))
        return process_ok("output\n")

    cli, _ = _cli(handler)
    with pytest.raises(ContainerError):
        cli.exec_capture(spec.name, ["id"])


def test_exec_capture_returns_output(spec: ContainerSpec) -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            payload = _payload(spec)
            payload["State"] = {"Status": "running"}
            return process_ok(json.dumps(payload))
        return process_ok("output\n")

    cli, _ = _cli(handler)
    result = cli.exec_capture(spec.name, ["id"])
    assert result == ExecResult(exit_code=0, stdout="output\n", stderr="")


def test_exec_interactive_returns_the_exit_code(spec: ContainerSpec) -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "inspect" in args:
            payload = _payload(spec)
            payload["State"] = {"Status": "running"}
            return process_ok(json.dumps(payload))
        return process_ok()

    cli, runner = _cli(handler)
    runner.interactive_code = 7
    assert cli.exec_interactive(spec.name, ["/bin/bash"]) == 7


def test_run_ephemeral_has_a_restricted_shape() -> None:
    cli, runner = _cli(lambda args, kwargs: process_ok("ok\n"))
    result = cli.run_ephemeral(
        "haibox/web-security:0.1.0",
        ["-c", "id"],
        entrypoint="/bin/sh",
        env={"EXTRA": "value"},
    )
    assert result.stdout == "ok\n"
    args = runner.calls[0]
    assert "--rm" in args
    assert "--network" in args
    assert args[args.index("--network") + 1] == "none"
    assert "--read-only" in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[args.index("--security-opt") + 1] == "no-new-privileges:true"
    assert args[args.index("--user") + 1] == "65534:65534"
    assert args[args.index("--entrypoint") + 1] == "/bin/sh"
    assert "EXTRA=value" in args


def test_run_ephemeral_rejects_a_privileged_network() -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok())
    with pytest.raises(ContainerError):
        cli.run_ephemeral("image", ["id"], network="host")


def test_run_ephemeral_rejects_root_user() -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok())
    with pytest.raises(ContainerError):
        cli.run_ephemeral("image", ["id"], user="0:0")


def test_build_image_passes_pins_and_labels() -> None:
    cli, runner = _cli(lambda args, kwargs: process_ok("built\n"))
    output = cli.build_image(
        "haibox/web-security:0.1.0",
        "/repo/images/web-security/Dockerfile",
        "/repo/images/web-security",
        labels={"haibox.image.name": "web-security"},
        build_args={"DEBIAN_SNAPSHOT": "20251101T000000Z"},
        no_cache=True,
    )
    assert output == "built\n"
    args = runner.calls[0]
    assert "build" in args
    assert args[args.index("--file") + 1].endswith("Dockerfile")
    assert args[args.index("--tag") + 1] == "haibox/web-security:0.1.0"
    assert "--no-cache" in args
    assert "haibox.image.name=web-security" in args
    assert "DEBIAN_SNAPSHOT=20251101T000000Z" in args


def test_build_failure_is_reported() -> None:
    cli, _ = _cli(lambda args, kwargs: process_fail("boom"))
    with pytest.raises(RuntimeFailure):
        cli.build_image("image", "Dockerfile", ".")


def test_on_command_redacts_secret_arguments() -> None:
    commands: list[list[str]] = []
    cli = DockerCli(
        DockerSettings(context="haibox"),
        runner=ScriptedRunner(lambda args, kwargs: process_ok()),
        on_command=commands.append,
    )
    cli.run_ephemeral(
        "image",
        ["tool"],
        env={"API_KEY": "super-secret-value"},
    )
    joined = " ".join(commands[0])
    assert "super-secret-value" not in joined
    assert "***REDACTED***" in joined


def test_inspect_optional_returns_none_for_missing_container() -> None:
    cli, _ = _cli(lambda args, kwargs: process_fail("not found"))
    assert cli.inspect_container_optional("haibox-demo") is None


def test_image_inspect_and_exists() -> None:
    payload = json.dumps(
        {
            "Id": "sha256:abc",
            "RepoTags": ["haibox/web-security:0.1.0"],
            "Created": "2026-01-01",
            "Config": {"Labels": {"haibox.image.name": "web-security"}},
        }
    )

    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "image" in args and "inspect" in args:
            return process_ok(payload)
        return process_fail("unexpected")

    cli, _ = _cli(handler)
    assert cli.image_exists("haibox/web-security:0.1.0")
    info = cli.image_inspect("haibox/web-security:0.1.0")
    assert info.id == "sha256:abc"
    assert info.labels["haibox.image.name"] == "web-security"


def test_network_inspect_rejects_an_invalid_name() -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok("{}"))
    with pytest.raises(ContainerError):
        cli.network_inspect("host")


def test_vpn_network_create_has_egress_and_vpn_labels() -> None:
    def handler(args: list[str], kwargs: dict[str, Any]):
        del kwargs
        if "network" in args and "inspect" in args:
            return process_fail("not found")
        if "network" in args and "create" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    cli.vpn_network_create("haibox-vpn-lab-net", "lab")
    create = next(call for call in runner.calls if "create" in call)
    assert "--internal" not in create
    assert "haibox.kind=vpn-network" in create
    assert "haibox.vpn=lab" in create


def test_vpn_network_remove_requires_vpn_ownership() -> None:
    payload = _vpn_network_payload(vpn_name="other")
    cli, _ = _cli(lambda args, kwargs: process_ok(payload))
    with pytest.raises(ContainerError, match="another VPN profile"):
        cli.vpn_network_remove("haibox-vpn-lab-net", "lab")


def test_vpn_network_remove_refuses_an_internal_network() -> None:
    payload = _vpn_network_payload(internal=True)
    cli, _ = _cli(lambda args, kwargs: process_ok(payload))
    with pytest.raises(ContainerError, match="must have egress"):
        cli.vpn_network_remove("haibox-vpn-lab-net", "lab")


def test_vpn_gateway_verification_accepts_the_expected_shape(
    gateway_spec: VpnGatewaySpec,
) -> None:
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(_gateway_payload(gateway_spec))))
    cli._verify_created_vpn_gateway(gateway_spec)


@pytest.mark.parametrize(
    ("mutator", "message"),
    [
        (
            lambda payload: payload["HostConfig"].__setitem__("Privileged", True),
            "privileged",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__(
                "CapAdd", ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"]
            ),
            "NET_ADMIN",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__(
                "Devices",
                [
                    {"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun"},
                    {"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm"},
                ],
            ),
            "dev/net/tun",
        ),
        (
            lambda payload: payload["Mounts"][0].__setitem__("RW", True),
            "read-only",
        ),
        (
            lambda payload: payload["HostConfig"].__setitem__(
                "PortBindings", {"1194/udp": [{"HostPort": "1194"}]}
            ),
            "publishes ports",
        ),
    ],
)
def test_vpn_gateway_verification_rejects_weakened_shapes(
    gateway_spec: VpnGatewaySpec, mutator, message: str
) -> None:
    payload = _gateway_payload(gateway_spec)
    mutator(payload)
    cli, _ = _cli(lambda args, kwargs: process_ok(json.dumps(payload)))
    with pytest.raises(ContainerError) as excinfo:
        cli._verify_created_vpn_gateway(gateway_spec)
    assert message.lower() in str(excinfo.value).lower()


def test_create_vpn_gateway_removes_a_failed_container(
    gateway_spec: VpnGatewaySpec,
) -> None:
    created = False
    payload = _gateway_payload(gateway_spec)
    payload["HostConfig"]["Privileged"] = True

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created
        del kwargs
        if "network" in args and "inspect" in args:
            return process_fail("not found")
        if "network" in args and "create" in args:
            return process_ok()
        if "inspect" in args:
            if not created:
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            created = True
            return process_ok("gateway-id\n")
        if "rm" in args:
            return process_ok()
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    with pytest.raises(ContainerError, match="privileged"):
        cli.create_vpn_gateway(gateway_spec)
    assert any(
        "rm" in call and "--force" in call and "--volumes" in call
        for call in runner.calls
    )


def test_create_container_sends_the_healthcheck_flags(spec_with_healthcheck) -> None:
    created = False
    network_created = False
    payload = _payload(spec_with_healthcheck)

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created, network_created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            return process_ok(json.dumps(payload)) if created else process_fail("not found")
        if "create" in args:
            created = True
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, runner = _cli(handler)
    assert cli.create_container(spec_with_healthcheck) == "container-id"
    create = next(call for call in runner.calls if "create" in call and "--health-cmd" in call)
    assert "curl -fsS http://127.0.0.1/" in create
    assert create[create.index("--health-retries") + 1] == "4"


def test_create_container_rejects_a_changed_healthcheck(spec_with_healthcheck) -> None:
    payload = _payload(spec_with_healthcheck)
    payload["Config"]["Healthcheck"]["Test"] = ["CMD-SHELL", "true"]
    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal created
        del kwargs
        if "network" in args and "inspect" in args:
            return process_ok(_network_payload())
        if "inspect" in args:
            return process_ok(json.dumps(payload)) if created else process_fail("not found")
        if "create" in args:
            created = True
            return process_ok("container-id\n")
        if "rm" in args:
            created = False
            return process_ok()
        return process_ok()

    cli, _ = _cli(handler)
    with pytest.raises(ContainerError, match="healthcheck command was changed"):
        cli.create_container(spec_with_healthcheck)


def test_list_containers_fills_the_health_field() -> None:
    lines = [
        {
            "ID": "a" * 12,
            "Names": "haibox-demo",
            "Image": "haibox/core:0.1.0",
            "State": "running",
            "Status": "Up 1 minute (healthy)",
            "Labels": "haibox.managed=true,haibox.engagement=demo",
            "CreatedAt": "2026-01-01 00:00:00 +0000 UTC",
        },
        {
            "ID": "b" * 12,
            "Names": "haibox-plain",
            "Image": "haibox/core:0.1.0",
            "State": "running",
            "Status": "Up 1 minute",
            "Labels": "haibox.managed=true",
            "CreatedAt": "2026-01-01 00:00:00 +0000 UTC",
        },
    ]
    payload = "\n".join(json.dumps(line) for line in lines)
    cli, runner = _cli(lambda args, kwargs: process_ok(payload))

    containers = cli.list_containers()

    assert [item.health for item in containers] == ["healthy", ""]
    assert "ps" in runner.calls[0]
    assert "--all" in runner.calls[0]


def test_created_container_verifies_custom_tools_mount(
    spec: ContainerSpec, tmp_path: Path
) -> None:
    from haibox.custom_tools import CUSTOM_TOOLS_CONTAINER_PATH

    tools = tmp_path / "custom-tools"
    (tools / "bin").mkdir(parents=True)
    spec = dataclasses.replace(spec, custom_tools=tools)
    payload = _payload(spec)
    payload["Mounts"].append(
        {
            "Type": "bind",
            "Source": str(tools),
            "Destination": CUSTOM_TOOLS_CONTAINER_PATH,
            "RW": False,
        }
    )
    network_created = False
    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal network_created, created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            # The first inspect is the pre-create existence check.
            if not created:
                created = True
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, _ = _cli(handler)
    cli.create_container(spec)


def test_created_container_refuses_writable_custom_tools_mount(
    spec: ContainerSpec, tmp_path: Path
) -> None:
    from haibox.custom_tools import CUSTOM_TOOLS_CONTAINER_PATH

    tools = tmp_path / "custom-tools"
    (tools / "bin").mkdir(parents=True)
    spec = dataclasses.replace(spec, custom_tools=tools)
    payload = _payload(spec)
    payload["Mounts"].append(
        {
            "Type": "bind",
            "Source": str(tools),
            "Destination": CUSTOM_TOOLS_CONTAINER_PATH,
            "RW": True,
        }
    )
    network_created = False
    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal network_created, created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            # The first inspect is the pre-create existence check.
            if not created:
                created = True
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, _ = _cli(handler)
    with pytest.raises(ContainerError, match="not read-only"):
        cli.create_container(spec)


def test_created_container_refuses_unspecified_custom_tools_mount(
    spec: ContainerSpec, tmp_path: Path
) -> None:
    from haibox.custom_tools import CUSTOM_TOOLS_CONTAINER_PATH

    payload = _payload(spec)
    payload["Mounts"].append(
        {
            "Type": "bind",
            "Source": str(tmp_path / "custom-tools"),
            "Destination": CUSTOM_TOOLS_CONTAINER_PATH,
            "RW": False,
        }
    )
    network_created = False
    created = False

    def handler(args: list[str], kwargs: dict[str, Any]):
        nonlocal network_created, created
        del kwargs
        if "network" in args and "inspect" in args:
            return (
                process_ok(_network_payload())
                if network_created
                else process_fail("not found")
            )
        if "network" in args and "create" in args:
            network_created = True
            return process_ok()
        if "inspect" in args:
            # The first inspect is the pre-create existence check.
            if not created:
                created = True
                return process_fail("not found")
            return process_ok(json.dumps(payload))
        if "create" in args:
            return process_ok("container-id\n")
        return process_fail("unexpected")

    cli, _ = _cli(handler)
    with pytest.raises(ContainerError, match="without a specification"):
        cli.create_container(spec)
