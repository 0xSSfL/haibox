"""Fail-closed verification of a VPN gateway's real egress state.

Owning a gateway container is not the same as having a working tunnel. This
module turns the gateway's observed state into a single verdict, gathered from
the gateway's own namespace through the runtime seam. A runner must never be
started on the strength of ``vpn up`` alone.

The checks are deliberately structural and source-local:

* the container is managed by HAIBOX, is a VPN gateway for this profile, and is
  running;
* a tunnel interface exists (``wg0`` for WireGuard, ``tun0`` for OpenVPN);
* the default route goes through that interface;
* an exit-IP command succeeds and returns a nonempty address;
* IPv6 is either tunnelled or has no default route (no silent leak).

There is no provider lookup, no "warn and continue", and no claim about the
operator's authorisation. A tunnel whose exit IP matches the host's public IP is
reported as a leak, because it means traffic is still leaving the workstation.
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


def _default_route_via(text: str, interface: str) -> bool:
    """True when the IPv4 default route is through ``interface``.

    ``ip route`` prints ``default dev wg0 ...`` or ``default via 10.0.0.1 dev
    wg0``. A route that exists but uses another device is not a tunnel route.
    """

    for line in text.splitlines():
        parts = line.strip().split()
        if parts and parts[0] == "default" and interface in parts:
            return True
    return False


def _ipv6_safe(text: str, interface: str) -> bool:
    """IPv6 is safe when it has no default route or tunnels through the gateway."""

    for line in text.splitlines():
        parts = line.strip().split()
        if parts and parts[0] in ("default", "::/0") and interface not in parts:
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

    ``host_public_ip`` is optional evidence supplied by the caller (typically a
    command run on the host). When it is a valid address and the tunnel's exit
    IP matches it, the tunnel is reported as leaking. The gateway itself never
    receives the host value and no credential is read here.

    ``commands`` lets tests replace the probe commands without touching the
    runtime. Production uses the defaults below.
    """

    profile = spec.profile_name
    info = runtime.inspect_container_optional(spec.name)
    checks: dict[str, bool] = {
        "managed": False,
        "gateway_kind": False,
        "profile": False,
        "running": False,
        "tunnel_interface": False,
        "default_route": False,
        "exit_ip": False,
        "no_host_exit_ip": True,
        "ipv6_safe": True,
    }
    details: dict[str, str] = {}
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
    checks["default_route"] = _default_route_via(route4_out, interface)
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
        reason = result.details.get("gateway") or result.details.get("probe") or "unknown failure"
        raise VpnError(
            f"VPN gateway {spec.name!r} is not ready ({failed or 'unknown failure'}): {reason}"
        )
    return result
