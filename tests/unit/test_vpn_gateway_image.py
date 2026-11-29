"""The trusted VPN gateway definition matches the runtime image reference."""

from __future__ import annotations

from haibox.images.catalog import ImageCatalog
from haibox.runtime.vpn_spec import VPN_GATEWAY_IMAGE


def test_vpn_gateway_manifest_matches_runtime_image() -> None:
    manifest = ImageCatalog().load("vpn-gateway")
    assert manifest.name == "vpn-gateway"
    assert manifest.version == "0.1.0"
    assert manifest.status == "experimental"
    assert manifest.image_ref == VPN_GATEWAY_IMAGE == "haibox/vpn-gateway:0.1.0"
    assert manifest.base.startswith("debian:13-slim@sha256:")
    assert manifest.build_args.get("DEBIAN_SNAPSHOT") == "20261108T000000Z"


def test_vpn_gateway_tools_are_the_minimal_tunnel_probe_set() -> None:
    manifest = ImageCatalog().load("vpn-gateway")
    tools = {tool.name: tool.verify for tool in manifest.tools}
    assert tools == {
        "openvpn": "openvpn --version",
        "wireguard-tools": "wg --version",
        "iproute2": "ip -V",
        "wget": "wget --version",
    }
    assert all(not tool.verify_version for tool in manifest.tools)
