"""Unit tests for host-only custom tools."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError as PydanticValidationError
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.custom_tools import (
    MAX_CUSTOM_TOOL_BYTES,
    add_tool,
    custom_tools_available,
    ensure_custom_tools_readable,
    initialize,
    list_tools,
    remove_tool,
    verify_structure,
)
from haibox.errors import ConfigError, ValidationError
from haibox.models import CustomTool, CustomToolsManifest
from haibox.paths import Paths
from tests.conftest import invoke


def _tool_source(tmp_path: Path, name: str = "tool", body: bytes = b"#!/bin/sh\necho ok\n") -> Path:
    source = tmp_path / name
    source.write_bytes(body)
    return source


def test_initialize_is_idempotent(paths: Paths) -> None:
    first = initialize(paths)
    second = initialize(paths)
    assert first == second == paths.custom_tools_dir
    for directory in (first, first / "bin", first / "share"):
        assert directory.is_dir()
        assert directory.stat().st_mode & stat.S_IXOTH
    manifest = paths.custom_tools_manifest_file
    assert manifest.is_file()
    assert yaml.safe_load(manifest.read_text(encoding="utf-8")) == {
        "api_version": "haibox/v1",
        "kind": "CustomTools",
        "tools": [],
    }
    assert custom_tools_available(paths)


def test_custom_tools_unavailable_before_initialize(paths: Paths) -> None:
    assert not custom_tools_available(paths)
    with pytest.raises(ConfigError, match="not initialized"):
        list_tools(paths)


@pytest.mark.parametrize(
    "name",
    ["", "../escape", "Bad", "with_space", "semi;colon", "a" * 41],
)
def test_invalid_tool_names_are_rejected(name: str) -> None:
    with pytest.raises(PydanticValidationError):
        CustomTool(name=name, file="bin/x", sha256="0" * 64)


@pytest.mark.parametrize(
    "file",
    ["/etc/passwd", "bin/../x", "share/x", "bin/x/y", "bin/Bad"],
)
def test_invalid_tool_files_are_rejected(file: str) -> None:
    with pytest.raises(PydanticValidationError):
        CustomTool(name="x", file=file, sha256="0" * 64)


def test_tool_file_must_match_name() -> None:
    with pytest.raises(PydanticValidationError, match="bin/<tool name>"):
        CustomTool(name="x", file="bin/y", sha256="0" * 64)


def test_invalid_sha256_is_rejected() -> None:
    with pytest.raises(PydanticValidationError, match="lowercase hex"):
        CustomTool(name="x", file="bin/x", sha256="A" * 64)


def test_duplicate_names_are_rejected() -> None:
    tool = CustomTool(name="x", file="bin/x", sha256="0" * 64)
    with pytest.raises(PydanticValidationError, match="unique"):
        CustomToolsManifest(tools=[tool, tool])


def test_add_tool_copies_file_and_writes_digest(paths: Paths, tmp_path: Path) -> None:
    source = _tool_source(tmp_path)
    tool = add_tool(paths, "scanner", source, description="  local helper ")

    assert tool.name == "scanner"
    assert tool.description == "local helper"
    target = paths.custom_tools_dir / "bin" / "scanner"
    assert target.is_file()
    assert not target.is_symlink()
    assert target.stat().st_mode & stat.S_IXOTH
    assert tool.sha256 == hashlib.sha256(target.read_bytes()).hexdigest()
    assert [item.name for item in list_tools(paths)] == ["scanner"]


def test_add_tool_refuses_duplicate_unless_forced(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path, body=b"first"))
    with pytest.raises(ConfigError, match="already exists"):
        add_tool(paths, "scanner", _tool_source(tmp_path, body=b"second"))
    add_tool(paths, "scanner", _tool_source(tmp_path, body=b"second"), force=True)
    assert "second" in (paths.custom_tools_dir / "bin" / "scanner").read_text()


def test_add_tool_refuses_symlink_source(paths: Paths, tmp_path: Path) -> None:
    source = _tool_source(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(source)
    with pytest.raises(ConfigError, match="symbolic link"):
        add_tool(paths, "scanner", link)


def test_add_tool_refuses_missing_source(paths: Paths, tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not a regular file"):
        add_tool(paths, "scanner", tmp_path / "missing")


def test_add_tool_refuses_oversized_source(paths: Paths, tmp_path: Path) -> None:
    source = _tool_source(tmp_path, body=b"x" * (MAX_CUSTOM_TOOL_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        add_tool(paths, "scanner", source)


def test_remove_tool_updates_manifest_and_file(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    remove_tool(paths, "scanner")
    assert list_tools(paths) == []
    assert not (paths.custom_tools_dir / "bin" / "scanner").exists()
    with pytest.raises(ConfigError, match="not found"):
        remove_tool(paths, "scanner")


def test_verify_structure_accepts_a_valid_layout(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    assert verify_structure(paths) == []


def test_verify_structure_refuses_missing_directory(paths: Paths) -> None:
    problems = verify_structure(paths)
    assert problems == ["custom tools directory is missing or a symbolic link"]


def test_verify_structure_refuses_linked_directory(paths: Paths, tmp_path: Path) -> None:
    initialize(paths)
    real = tmp_path / "real-share"
    real.mkdir()
    linked = paths.custom_tools_dir / "share"
    linked.rmdir()
    linked.symlink_to(real, target_is_directory=True)
    assert any("linked directory: share" in problem for problem in verify_structure(paths))


def test_verify_structure_detects_digest_mismatch(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    (paths.custom_tools_dir / "bin" / "scanner").write_bytes(b"changed")
    problems = verify_structure(paths)
    assert any("digest does not match" in problem for problem in problems)


def test_verify_structure_detects_non_executable_tool(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    (paths.custom_tools_dir / "bin" / "scanner").chmod(0o644)
    problems = verify_structure(paths)
    assert any("not world-executable" in problem for problem in problems)


def test_verify_structure_detects_linked_tool(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    target = paths.custom_tools_dir / "bin" / "scanner"
    replacement = _tool_source(tmp_path, name="replacement")
    target.unlink()
    target.symlink_to(replacement)
    problems = verify_structure(paths)
    assert any("tool file is a symbolic link" in problem for problem in problems)


def test_verify_structure_detects_invalid_manifest(paths: Paths) -> None:
    initialize(paths)
    paths.custom_tools_manifest_file.write_text("tools: not-a-list\n", encoding="utf-8")
    problems = verify_structure(paths)
    assert problems and "invalid custom tools manifest" in problems[0]


def test_available_false_for_invalid_manifest(paths: Paths) -> None:
    initialize(paths)
    paths.custom_tools_manifest_file.write_text("[]\n", encoding="utf-8")
    assert not custom_tools_available(paths)


def test_ensure_readable_accepts_world_access(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    ensure_custom_tools_readable(paths.custom_tools_dir, os.getuid() + 1, os.getgid() + 1)


def test_ensure_readable_refuses_linked_root(paths: Paths, tmp_path: Path) -> None:
    initialize(paths)
    real = tmp_path / "real-tools"
    real.mkdir()
    linked = paths.custom_tools_dir
    linked.rename(tmp_path / "original-tools")
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(ValidationError, match="real directory"):
        ensure_custom_tools_readable(linked, os.getuid(), os.getgid())


def test_ensure_readable_refuses_unreadable_directory(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    (paths.custom_tools_dir / "bin").chmod(0o700)
    with pytest.raises(ValidationError, match="not traversable"):
        ensure_custom_tools_readable(paths.custom_tools_dir, os.getuid() + 1, os.getgid() + 1)


def test_ensure_readable_refuses_unreadable_tool(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    (paths.custom_tools_dir / "bin" / "scanner").chmod(0o700)
    with pytest.raises(ValidationError, match="not readable"):
        ensure_custom_tools_readable(paths.custom_tools_dir, os.getuid() + 1, os.getgid() + 1)


def test_ensure_readable_refuses_invalid_manifest(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    paths.custom_tools_manifest_file.write_text("[]\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="invalid custom tools manifest"):
        ensure_custom_tools_readable(paths.custom_tools_dir, os.getuid(), os.getgid())


def test_cli_init_add_list_verify_and_remove_audits(
    cli_runner: CliRunner, paths: Paths, tmp_path: Path
) -> None:
    result = invoke(cli_runner, paths, "custom-tools", "init")
    assert result.exit_code == 0, result.output
    assert "does not execute custom tools" in result.output

    source = _tool_source(tmp_path)
    result = invoke(
        cli_runner,
        paths,
        "custom-tools",
        "add",
        "scanner",
        str(source),
        "--description",
        "helper",
    )
    assert result.exit_code == 0, result.output

    result = invoke(cli_runner, paths, "--json", "custom-tools", "list")
    assert result.exit_code == 0, result.output
    assert '"name": "scanner"' in result.output
    assert '"description": "helper"' in result.output

    result = invoke(cli_runner, paths, "--json", "custom-tools", "verify")
    assert result.exit_code == 0, result.output
    assert '"ready": true' in result.output
    assert '"execution": "never"' in result.output

    result = invoke(cli_runner, paths, "custom-tools", "remove", "scanner", "--yes")
    assert result.exit_code == 0, result.output

    events = [entry["event"] for entry in AuditLog(paths.platform_audit_file()).read()]
    assert "custom-tools.initialized" in events
    assert "custom-tools.tool.added" in events
    assert "custom-tools.tool.removed" in events


def test_cli_path_and_reader_check(cli_runner: CliRunner, paths: Paths, tmp_path: Path) -> None:
    invoke(cli_runner, paths, "custom-tools", "init")
    result = invoke(cli_runner, paths, "custom-tools", "path")
    assert result.exit_code == 0, result.output
    assert result.output.strip() == str(paths.custom_tools_dir)

    result = invoke(
        cli_runner,
        paths,
        "custom-tools",
        "check-reader",
        "--uid",
        str(os.getuid()),
        "--gid",
        str(os.getgid()),
    )
    assert result.exit_code == 0, result.output


def test_broken_layout_is_unavailable_and_not_mounted(paths: Paths, tmp_path: Path) -> None:
    add_tool(paths, "scanner", _tool_source(tmp_path))
    (paths.custom_tools_dir / "bin" / "scanner").write_bytes(b"tampered")
    assert not custom_tools_available(paths)
