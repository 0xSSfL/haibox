"""Inventory serialization, metadata, and drift checks without Docker."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from stat import S_IMODE
from uuid import UUID

import pytest

from haibox.images.catalog import ImageCatalog
from haibox.images.inventory import (
    Inventory,
    VersionMismatch,
    compare_inventories,
    inventory_for,
    parse_version_output,
)
from haibox.images.verify import verification_script
from haibox.models import ImageManifest, ImageTool
from haibox.paths import Paths
from haibox.runtime.base import ExecResult
from tests.conftest import invoke
from tests.fakes import FakeRuntime


def _tool(name: str, version: str = "v2.3.0", **metadata: str) -> ImageTool:
    return ImageTool(name=name, version=version, verify=f"{name} --version", **metadata)


def _manifest(*tools: ImageTool) -> ImageManifest:
    return ImageManifest(name="demo", version="1.0.0", base="scratch", tools=list(tools))


def test_inventory_shape_and_canonical_digests() -> None:
    manifest = _manifest(_tool("zebra"), _tool("alpha", source="apt"))
    inventory = inventory_for(manifest)
    payload = inventory.to_dict()
    assert set(payload) == {
        "api_version", "image", "image_version", "base", "manifest_digest", "tools"
    }
    assert payload["api_version"] == "haibox-inventory/v1"
    assert payload["image"] == "demo"
    assert payload["image_version"] == "1.0.0"
    assert payload["base"] == "scratch"
    assert payload["tools"][0] == {
        "name": "alpha",
        "version": "v2.3.0",
        "source": "apt",
        "checksum": "",
        "licence": "",
        "install_path": "",
        "verify": "alpha --version",
        "verify_version": False,
    }
    assert [tool["name"] for tool in payload["tools"]] == ["alpha", "zebra"]
    for digest, content in (
        (inventory.manifest_digest, manifest.model_dump(mode="json")),
        (inventory.digest, payload),
    ):
        canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        assert digest == hashlib.sha256(canonical.encode()).hexdigest()
    assert Inventory.from_dict(payload) == inventory
    assert inventory_for(manifest).digest == inventory.digest


def test_digest_changes_with_tool_version_but_ignores_timestamps() -> None:
    inventory = inventory_for(_manifest(_tool("alpha")))
    payload = inventory.to_dict()
    first = Inventory.from_dict({**payload, "timestamp": "2026-11-01T00:00:00Z"})
    second = Inventory.from_dict({**payload, "timestamp": "2026-11-02T00:00:00Z"})
    assert first.digest == second.digest == inventory.digest
    changed = inventory_for(_manifest(_tool("alpha", "v2.3.1")))
    assert changed.manifest_digest != inventory.manifest_digest
    assert changed.digest != inventory.digest


def test_compare_inventories_uses_only_tool_name_and_version() -> None:
    expected = inventory_for(_manifest(_tool("missing"), _tool("shared"), _tool("same")))
    observed = inventory_for(
        _manifest(_tool("extra"), _tool("shared", "v3.0.0"), _tool("same", source="archive"))
    )
    result = compare_inventories(expected, observed)
    assert result.missing == ["missing"]
    assert result.extra == ["extra"]
    assert result.version_mismatch == [VersionMismatch("shared", "v2.3.0", "v3.0.0")]
    assert not result.ok

    same_versions = inventory_for(
        _manifest(_tool("same", source="archive"), _tool("shared"), _tool("missing"))
    )
    assert compare_inventories(expected, same_versions).ok


@pytest.mark.parametrize(
    ("pin", "output", "matched"),
    [
        ("v2.3.0", "tool version (v2.3.0)\n", True),
        ("2.3.0", "tool reports 2.3.0.\n", True),
        ("v2.3.0", "tool version v2.3.01", False),
        ("v2.3.0", "tool version v2.3.0-rc1", False),
        ("v2.3.0", "tool version v2.3.0.1", False),
        ("v2.3.0", "tool version x_v2.3.0", False),
        ("v2.3.0", "tool version v1.5.0", False),
        ("debian-snapshot", "", True),
        ("", "", True),
    ],
)
def test_parse_version_output(pin: str, output: str, matched: bool) -> None:
    tool = _tool("example").model_copy(update={"version": pin, "verify_version": True})
    assert parse_version_output(tool, output) is matched


def test_a_tool_that_does_not_opt_in_is_not_checked() -> None:
    # ``command -v`` prints a path, so a liveness probe must not be a failure.
    tool = ImageTool(name="whois", version="1.0.0", verify="command -v whois")
    assert parse_version_output(tool, "/usr/bin/whois\n") is True


def test_every_catalog_tool_defaults_to_no_version_assertion() -> None:
    manifest = ImageCatalog().load("web-security")
    assert manifest.tools
    assert not any(tool.verify_version for tool in manifest.tools)


@pytest.mark.parametrize(
    "metadata",
    [
        {"source": "https://example.org\nsecond"},
        {"source": "https://example.org\u2028second"},
        {"install_path": " -unexpected"},
        {"licence": "a" * 1025},
        {"checksum": "a" * 63},
        {"checksum": "A" * 64},
    ],
)
def test_inventory_tool_metadata_validation(metadata: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        _tool("example", **metadata)


def test_all_existing_manifests_load() -> None:
    root = Path(__file__).resolve().parents[2] / "images"
    files = sorted(root.glob("*/manifest.yaml"))
    assert files
    for path in files:
        assert inventory_for(ImageCatalog(root).load(path.parent.name)).image == path.parent.name
    assert _tool("example", checksum="a" * 64).checksum == "a" * 64


def test_cli_inventory_writes_private_json_and_audits(cli_runner, paths, cli, tmp_path) -> None:
    output = tmp_path / "inventory.json"
    output.write_text("previous contents\n")
    output.chmod(0o644)
    result = invoke(
        cli_runner, paths, "image", "inventory", "core", "--json", "--output", str(output)
    )

    inventory = inventory_for(ImageCatalog().load("core"))
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == json.loads(output.read_text()) == inventory.to_dict()
    assert S_IMODE(output.stat().st_mode) == 0o600
    entries = (paths.logs_dir / "audit.jsonl").read_text().splitlines()
    assert [(entry["event"], entry["data"]) for entry in map(json.loads, entries)] == [
        ("image.inventory", {"name": "core", "digest": inventory.digest})
    ]
    assert not cli.called("ensure_available")


def test_cli_inventory_refuses_symlink(cli_runner, paths, cli, tmp_path) -> None:
    target = tmp_path / "target"
    target.write_text("original")
    output = tmp_path / "inventory.json"
    output.symlink_to(target)

    result = invoke(cli_runner, paths, "image", "inventory", "core", "--output", str(output))

    assert result.exit_code != 0
    assert "cannot write inventory" in str(result.exception)
    assert output.is_symlink()
    assert target.read_text() == "original"


def test_cli_verify_attributes_drift_to_the_correct_tool(
    cli_runner, paths: Paths, cli: FakeRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    alpha = _tool("alpha").model_copy(update={"verify_version": True})
    beta = _tool("beta", "v1.0.0").model_copy(update={"verify_version": True})
    manifest = _manifest(alpha, beta)
    monkeypatch.setattr("haibox.cli.image_cmd.ImageCatalog.load", lambda *_: manifest)
    verify_id = UUID(int=0)
    monkeypatch.setattr("haibox.images.verify.uuid4", lambda: verify_id)
    boundary = f"\nhaibox-verify-{verify_id.hex}\n"
    output = boundary.join(["", "alpha v2.3.01\n", "beta v1.0.0 mentions v2.3.0\n", ""])
    cli.ephemeral_result = ExecResult(0, output, "")
    result = invoke(cli_runner, paths, "image", "verify", "demo")
    assert result.exit_code != 0
    assert "image version drift" in str(result.exception)
    assert "alpha (expected v2.3.0)" in str(result.exception)
    assert "beta" not in str(result.exception)


def test_verify_script_captures_stderr_and_preserves_failure() -> None:
    manifest = _manifest(
        _tool("first").model_copy(update={"verify": "printf 'v2.3.0' >&2"}),
        _tool("second").model_copy(update={"verify": "false"}),
        _tool("third").model_copy(update={"verify": "printf 'unexpected'"}),
    )
    # Run only the trusted synthetic commands locally, with a stub for id -u.
    script = "id() { printf '65534'; }\n" + verification_script(manifest, "marker")
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert result.stdout == "\nmarker\nv2.3.0\nmarker\n"
    assert result.stderr == ""
