"""Deterministic tool inventories derived from pinned image manifests."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from haibox.models import ImageManifest, ImageTool

API_VERSION = "haibox-inventory/v1"


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Inventory:
    api_version: str
    image: str
    image_version: str
    base: str
    manifest_digest: str
    tools: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["tools"].sort(key=lambda tool: tool["name"])
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Inventory:
        if payload.get("api_version") != API_VERSION:
            raise ValueError("unsupported inventory API version")
        fields = ("image", "image_version", "base", "manifest_digest")
        if any(not isinstance(payload.get(field), str) or not payload[field] for field in fields):
            raise ValueError("invalid inventory image metadata")
        if not re.fullmatch(r"[0-9a-f]{64}", payload["manifest_digest"]):
            raise ValueError("invalid inventory manifest digest")
        if not isinstance(payload.get("tools"), list):
            raise ValueError("inventory tools must be a list")
        tools = [ImageTool.model_validate(tool) for tool in payload["tools"]]
        if len({tool.name for tool in tools}) != len(tools):
            raise ValueError("inventory tool names must be unique")
        return cls(
            api_version=API_VERSION,
            image=payload["image"],
            image_version=payload["image_version"],
            base=payload["base"],
            manifest_digest=payload["manifest_digest"],
            tools=_tool_entries(tools),
        )

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())


def _tool_entries(tools: list[ImageTool]) -> list[dict[str, str]]:
    return [tool.model_dump(mode="json") for tool in sorted(tools, key=lambda tool: tool.name)]


def inventory_for(manifest: ImageManifest) -> Inventory:
    return Inventory(
        api_version=API_VERSION,
        image=manifest.name,
        image_version=manifest.version,
        base=manifest.base,
        manifest_digest=_digest(manifest.model_dump(mode="json")),
        tools=_tool_entries(manifest.tools),
    )


@dataclass(frozen=True)
class VersionMismatch:
    name: str
    expected: str
    observed: str


@dataclass(frozen=True)
class InventoryDelta:
    missing: list[str]
    extra: list[str]
    version_mismatch: list[VersionMismatch]

    @property
    def ok(self) -> bool:
        return not (self.missing or self.extra or self.version_mismatch)


def compare_inventories(expected: Inventory, observed: Inventory) -> InventoryDelta:
    expected_versions = {tool["name"]: tool["version"] for tool in expected.tools}
    observed_versions = {tool["name"]: tool["version"] for tool in observed.tools}
    return InventoryDelta(
        missing=sorted(expected_versions.keys() - observed_versions.keys()),
        extra=sorted(observed_versions.keys() - expected_versions.keys()),
        version_mismatch=[
            VersionMismatch(name, expected_versions[name], observed_versions[name])
            for name in sorted(expected_versions.keys() & observed_versions.keys())
            if expected_versions[name] != observed_versions[name]
        ],
    )


def parse_version_output(tool: ImageTool, output: str) -> bool:
    """Check for the exact pin in untrusted verify output.

    Tools opt in with ``verify_version`` because ``verify`` is a liveness probe
    for most of the catalog (``command -v whois``, ``test -x /usr/bin/dirb``)
    and its output cannot carry a version.  Failing those would turn a healthy
    image into a drift report, so the absence of an opt-in means "nothing to
    assert" rather than "assert nothing".
    """

    if not tool.verify_version:
        return True
    version = tool.version
    if not re.match(r"v?[0-9]", version):
        return True
    # A trailing sentence period is punctuation, while .<word> extends a version.
    token = rf"(?<![\w.+~:-]){re.escape(version)}(?![\w+~-]|[.:]\w)"
    return re.search(token, output) is not None
