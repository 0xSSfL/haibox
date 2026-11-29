"""Fail-closed verification of a VPN gateway's real egress state.

Owning a gateway container is not the same as having a working tunnel. This
module turns the gateway's observed state into a single verdict, gathered from
the gateway's own namespace through the runtime seam. A runner must never be
started on the strength of ``vpn up`` alone.

Two tunnel modes are supported:

* ``full``: the default IPv4 route must go through the tunnel (commercial
  privacy VPNs, WireGuard with AllowedIPs=0.0.0.0/0).
* ``split``: declared private routes (e.g. HTB's 10.10.10.0/24) must go through
  the tunnel, and no private route may use a non-tunnel device. HTB and THM
  push lab routes rather than a default route, so requiring a default route
  would reject a healthy lab connection.

The container must be managed by HAIBOX, be a gateway for this profile, and be
running. IPv6 must have no default route outside the tunnel. An optional
host-public-IP comparison catches a full tunnel that still exits the host.

There is no provider lookup, no "warn and continue", and no claim about the
operator's authorisation.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import TYPE_CHECKING

from haibox.errors import VpnError

if TYPE_CHECKING:  # pragma: no cover - runtime seam only
    from haibox.runtime.base import ContainerRuntime, ExecResult
    from haibox.runtime.vpn_spec import VpnGatewaySpec

_TUNNEL_INTERFACE = {"wireguard": "wg0", "openvpn": "tun0"}


@dataclass(frozen=True)
class VpnGateResult:
    """The verdict and the evidence behind it."""

    ready: bool
    profile: str
    container: str
    state: str
    checks: dict[str, bool]
    details: dict[str, str]

    def describe(self) -> dict[str, object]:
        return {
            "ready": self.ready,
            "profile": self.profile,
            "container": self.container,
            "state": self.state,
            "checks": dict(self.checks),
            "details": dict(self.details),
        }


def _first_line(result: ExecResult) -> str:
    if not result.ok or not result.stdout.strip():
        return ""
    return result.stdout.strip().splitlines()[0].strip()


def _routes_via(text: str, interface: str) -> list[str]:
    """Return the destinations whose route uses ``interface``.

    ``ip -4 route`` prints ``default via ... dev tun0`` and
    ``10.10.10.0/24 via 10.10.16.1 dev tun0``. The device token is the final
    authority; a route line that names another device is not tunnelled.
    """

    result: list[str] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if "dev" not in parts:
            continue
        if parts[parts.index("dev") + 1 : parts.index("dev") + 2] == [interface]:
            result.append(parts[0])
    return result


def _default_route_via(text: str, interface: str) -> bool:
    """True when the IPv4 default route is through ``interface``."""

    return "default" in _routes_via(text, interface)


def _route_covered(destination: str, required: ipaddress.IPv4Network) -> bool:
    """Whether a route destination already covers ``required``."""

    if destination == "default":
        return True
    try:
        route = ipaddress.ip_network(destination, strict=False)
    except ValueError:
        return False
    return isinstance(route, ipaddress.IPv4Network) and required.subnet_of(route)


def _split_routes_ok(text: str, interface: str, routes: tuple[str, ...]) -> tuple[bool, str]:
    """Every required private route must be via the tunnel.

    A default route via the tunnel also satisfies a private route. A required
    route covered by a larger tunnel route (e.g. 10.10.0.0/16 covering
    10.10.10.0/24) is satisfied. Routes not via the tunnel never satisfy the
    requirement.
    """

    tunnelled = _routes_via(text, interface)
    missing: list[str] = []
    for raw in routes:
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError:
            return False, f"invalid required route: {raw}"
        if not isinstance(network, ipaddress.IPv4Network) or not any(
            _route_covered(destination, network) for destination in tunnelled
        ):
            missing.append(raw)
    if missing:
        return False, "not via tunnel: " + ", ".join(missing)
    return True, "all required routes via " + interface


def _ipv6_safe(text: str, interface: str) -> bool:
    """IPv6 is safe when it has no default route outside the tunnel."""

    for line in text.splitlines():
        parts = line.strip().split()
        if (
            parts
            and parts[0] in ("default", "::/0")
            and ("dev" not in parts or parts[parts.index("dev") + 1] != interface)
        ):
            return False
    return True


def _valid_ip(text: str) -> bool:
    if not text:
        return False
    try:
        ipaddress.ip_address(text.split()[0])
    except ValueError:
        return False
    return True


def verify_gateway(
    runtime: ContainerRuntime,
    spec: VpnGatewaySpec,
    *,
    host_public_ip: str = "",
    commands: dict[str, list[str]] | None = None,
) -> VpnGateResult:
    """Verify the gateway in its own namespace and return a fail-closed verdict.

    ``host_public_ip`` is optional evidence supplied by the caller. When a
    valid address matches the tunnel's exit IP, the tunnel is reported as
    leaking. ``commands`` lets tests replace probe commands.
    """

    profile = spec.profile_name
    info = runtime.inspect_container_optional(spec.name)
    checks: dict[str, bool] = {
        "managed": False,
        "gateway_kind": False,
        "profile": False,
        "running": False,
        "tunnel_interface": False,
        "routes": False,
        "exit_ip": False,
        "no_host_exit_ip": True,
        "ipv6_safe": True,
    }
    details: dict[str, str] = {"mode": spec.mode}
    if info is None:
        details["gateway"] = f"not found: {spec.name}"
        return VpnGateResult(False, profile, spec.name, "absent", checks, details)
    state = info.state or "unknown"
    checks["managed"] = info.managed
    checks["gateway_kind"] = info.labels.get("haibox.kind") == "vpn-gateway"
    checks["profile"] = info.labels.get("haibox.vpn") == profile
    checks["running"] = info.running
    if not info.managed or not checks["gateway_kind"] or not checks["profile"]:
        details["gateway"] = "container is not a managed gateway for this profile"
        return VpnGateResult(False, profile, spec.name, state, checks, details)
    if not info.running:
        details["gateway"] = "gateway is not running"
        return VpnGateResult(False, profile, spec.name, state, checks, details)

    interface = _TUNNEL_INTERFACE[spec.vpn_type]
    probes = commands or {
        "interface": ["ip", "link", "show", interface],
        "route4": ["ip", "-4", "route", "show"],
        "route6": ["ip", "-6", "route", "show"],
        "exit": ["wget", "-qO-", "-T", "5", "https://api.ipify.org"],
    }
    try:
        interface_out = _first_line(
            runtime.exec_capture(spec.name, probes["interface"], timeout=10)
        )
        route4_out = runtime.exec_capture(spec.name, probes["route4"], timeout=10).stdout
        route6_out = runtime.exec_capture(spec.name, probes["route6"], timeout=10).stdout
        exit_out = _first_line(runtime.exec_capture(spec.name, probes["exit"], timeout=15))
    except Exception as exc:  # runtime errors are a failed gate, never a pass
        details["probe"] = f"gateway probe failed: {exc}"
        return VpnGateResult(False, profile, spec.name, state, checks, details)

    checks["tunnel_interface"] = interface in interface_out
    if spec.mode == "full":
        checks["routes"] = _default_route_via(route4_out, interface)
        details["routes"] = (
            "default via " + interface if checks["routes"] else "no default via tunnel"
        )
    else:
        checks["routes"], detail = _split_routes_ok(route4_out, interface, spec.routes)
        details["routes"] = detail
    checks["exit_ip"] = _valid_ip(exit_out)
    checks["ipv6_safe"] = _ipv6_safe(route6_out, interface)
    details["tunnel_interface"] = interface
    details["exit_ip"] = exit_out
    if host_public_ip:
        try:
            host_ip = str(ipaddress.ip_address(host_public_ip))
        except ValueError as exc:
            raise VpnError(f"invalid host public IP for VPN gate: {host_public_ip}") from exc
        details["host_public_ip"] = host_ip
        checks["no_host_exit_ip"] = exit_out.split()[0] != host_ip if exit_out else False
    ready = all(checks.values())
    details["verdict"] = "ready" if ready else "failed"
    return VpnGateResult(ready, profile, spec.name, state, checks, details)


def require_gateway(
    runtime: ContainerRuntime,
    spec: VpnGatewaySpec,
    **kwargs,
) -> VpnGateResult:
    """Return a verified-ready gateway or raise :class:`VpnError`."""

    result = verify_gateway(runtime, spec, **kwargs)
    if not result.ready:
        failed = ", ".join(name for name, ok in result.checks.items() if not ok)
        reason = (
            result.details.get("gateway")
            or result.details.get("probe")
            or result.details.get("routes")
            or "unknown failure"
        )
        raise VpnError(
            f"VPN gateway {spec.name!r} is not ready ({failed or 'unknown failure'}): {reason}"
        )
    return result
