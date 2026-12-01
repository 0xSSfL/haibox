"""Host-only custom tools exposed read-only to engagement runners.

This is an Exegol-inspired "my resources" equivalent, not an installer. HAIBOX
never executes a user-provided tool on the host and never mutates an image. A
validated directory is mounted read-only at a fixed path, and its ``bin``
subdirectory is prefixed onto ``PATH`` inside the runner.

Tools must be self-contained: the runner image supplies interpreters and shared
libraries. Structural verification checks files and metadata but does not
execute anything.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from haibox.errors import ConfigError, ValidationError
from haibox.models import CustomTool, CustomToolsManifest
from haibox.paths import Paths

CUSTOM_TOOLS_CONTAINER_PATH = "/opt/haibox/custom-tools"
CUSTOM_TOOLS_BIN_CONTAINER_PATH = "/opt/haibox/custom-tools/bin"
MAX_CUSTOM_TOOL_BYTES = 64 * 1024 * 1024

# Every HAIBOX catalog image sets this PATH explicitly. When a profile does
# not override PATH, the custom bin directory is prepended to this value
# rather than replacing it, so ordinary commands keep resolving.
DEFAULT_RUNNER_PATH = "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"

# Profile names are validated here rather than imported from haibox.profiles,
# which imports this module's caller chain; the pattern is the same one
# haibox.profiles uses so a value accepted here is accepted there too.
_PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def _copy_with_mode(source: Path, destination: Path, mode: int) -> None:
    with source.open("rb") as src:
        data = src.read(MAX_CUSTOM_TOOL_BYTES + 1)
    if len(data) > MAX_CUSTOM_TOOL_BYTES:
        raise ConfigError(f"custom tool is larger than {MAX_CUSTOM_TOOL_BYTES} bytes")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{destination.name}-", suffix=".tmp", dir=str(destination.parent)
    )
    temp = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(destination)
        destination.chmod(mode)
    except Exception:
        temp.unlink(missing_ok=True)
        raise


def _write_manifest(path: Path, manifest: CustomToolsManifest) -> None:
    payload = _manifest_payload(manifest)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}-", suffix=".tmp", dir=str(path.parent)
    )
    temp = Path(temp_name)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(path)
        path.chmod(0o644)
    except Exception:
        temp.unlink(missing_ok=True)
        raise


def _load_manifest(paths: Paths) -> CustomToolsManifest:
    manifest_path = paths.custom_tools_manifest_file
    if manifest_path.is_symlink():
        raise ConfigError("custom tools manifest must not be a symbolic link")
    if not manifest_path.is_file():
        raise ConfigError("custom tools are not initialized; run 'haibox custom-tools init'")
    try:
        raw: Any = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read custom tools manifest: {exc}") from exc
    try:
        return CustomToolsManifest.model_validate(raw)
    except PydanticValidationError as exc:
        raise ConfigError(f"invalid custom tools manifest: {exc}") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def custom_tools_available(paths: Paths) -> bool:
    """True only for an initialized directory that passes structural checks.

    A broken tool directory (missing file, digest mismatch, symlink) is treated
    as unavailable rather than mounted: a runner either gets the whole verified
    directory or none of it.
    """

    root = paths.custom_tools_dir
    if root.is_symlink() or not root.is_dir():
        return False
    if paths.custom_tools_manifest_file.is_symlink():
        return False
    return not verify_structure(paths)


def initialize(paths: Paths) -> Path:
    """Create the custom-tools layout without overwriting existing data."""

    root = paths.custom_tools_dir
    if root.is_symlink():
        raise ConfigError("custom tools path must not be a symbolic link")
    for path in (root, root / "bin", root / "share"):
        path.mkdir(parents=True, exist_ok=True, mode=0o755)
        try:
            path.chmod(0o755)
        except OSError as exc:
            raise ConfigError(f"cannot set permissions on {path}: {exc}") from exc
    manifest = paths.custom_tools_manifest_file
    if not manifest.exists():
        _write_manifest(manifest, CustomToolsManifest())
    return root


def list_tools(paths: Paths) -> list[CustomTool]:
    return list(_load_manifest(paths).tools)


def tools_for_profile(paths: Paths, profile: str) -> list[CustomTool]:
    """Return the tools a runner of ``profile`` should see.

    A tool with an empty ``profiles`` list is global. A tool whose ``profiles``
    names this profile is included; a tool scoped to other profiles is not.
    The result keeps manifest order, which is sorted by tool name.
    """

    if not custom_tools_available(paths):
        return []
    manifest = _load_manifest(paths)
    selected: list[CustomTool] = []
    for tool in manifest.tools:
        if not tool.profiles or profile in tool.profiles:
            selected.append(tool)
    return selected


def add_tool(
    paths: Paths,
    name: str,
    source: Path,
    *,
    description: str = "",
    profiles: Sequence[str] = (),
    force: bool = False,
) -> CustomTool:
    initialize(paths)
    manifest = _load_manifest(paths)
    existing = {tool.name: tool for tool in manifest.tools}
    if name in existing and not force:
        raise ConfigError(f"custom tool already exists: {name}")
    if source.is_symlink():
        raise ConfigError("custom tool source must not be a symbolic link")
    if not source.is_file():
        raise ConfigError(f"custom tool source is not a regular file: {source}")
    if source.stat().st_size > MAX_CUSTOM_TOOL_BYTES:
        raise ConfigError(f"custom tool is larger than {MAX_CUSTOM_TOOL_BYTES} bytes")
    scoped = sorted({item.strip() for item in profiles if item.strip()})
    for item in scoped:
        if not _PROFILE_NAME_RE.fullmatch(item):
            raise ConfigError(f"invalid profile name for custom tool: {item!r}")

    destination = paths.custom_tools_dir / "bin" / name
    _copy_with_mode(source, destination, 0o755)
    tool = CustomTool(
        name=name,
        file=f"bin/{name}",
        sha256=_sha256(destination),
        profiles=scoped,
    )
    if description.strip():
        tool = tool.model_copy(update={"description": description.strip()})
    tools = [item for item in manifest.tools if item.name != name]
    tools.append(tool)
    tools.sort(key=lambda item: item.name)
    _write_manifest(paths.custom_tools_manifest_file, CustomToolsManifest(tools=tools))
    return tool


def remove_tool(paths: Paths, name: str) -> None:
    manifest = _load_manifest(paths)
    tools = [tool for tool in manifest.tools if tool.name == name]
    if not tools:
        raise ConfigError(f"custom tool not found: {name}")
    remaining = [tool for tool in manifest.tools if tool.name != name]
    _write_manifest(paths.custom_tools_manifest_file, CustomToolsManifest(tools=remaining))
    target = paths.custom_tools_dir / "bin" / name
    if target.is_file() and not target.is_symlink():
        target.unlink()


def verify_structure(paths: Paths) -> list[str]:
    """Return structural problems. Never executes a custom tool."""

    problems: list[str] = []
    root = paths.custom_tools_dir
    if root.is_symlink() or not root.is_dir():
        return ["custom tools directory is missing or a symbolic link"]
    manifest_path = paths.custom_tools_manifest_file
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return ["custom tools manifest is missing or a symbolic link"]
    try:
        manifest = _load_manifest(paths)
    except ConfigError as exc:
        return [str(exc)]
    for directory in (root, root / "bin", root / "share"):
        if directory.is_symlink() or not directory.is_dir():
            problems.append(f"missing or linked directory: {directory.name}")
        elif not directory.stat().st_mode & stat.S_IXOTH:
            problems.append(f"directory is not world-traversable: {directory.name}")
    for tool in manifest.tools:
        path = root / tool.file
        if path.is_symlink():
            problems.append(f"{tool.name}: tool file is a symbolic link")
            continue
        if not path.is_file():
            problems.append(f"{tool.name}: tool file is missing")
            continue
        if not path.stat().st_mode & stat.S_IXOTH:
            problems.append(f"{tool.name}: tool file is not world-executable")
        if _sha256(path) != tool.sha256:
            problems.append(f"{tool.name}: digest does not match the manifest")
    return problems


def _manifest_payload(manifest: CustomToolsManifest) -> bytes:
    return str(
        yaml.safe_dump(
            manifest.model_dump(mode="json"),
            sort_keys=False,
            allow_unicode=True,
        )
    ).encode("utf-8")


def _render_is_current(root: Path, manifest: CustomToolsManifest) -> bool:
    """True when ``root`` already holds exactly this manifest and its files.

    Every spec build renders, including read-only commands such as
    ``container logs``. Comparing the rendered manifest first keeps those from
    rewriting the tree on each call, and a digest check keeps a hand-edited
    render from being mounted.
    """

    if root.is_symlink() or not root.is_dir():
        return False
    rendered_manifest = root / "custom-tools.yaml"
    if rendered_manifest.is_symlink() or not rendered_manifest.is_file():
        return False
    if rendered_manifest.read_bytes() != _manifest_payload(manifest):
        return False
    for tool in manifest.tools:
        path = root / tool.file
        if path.is_symlink() or not path.is_file():
            return False
        if _sha256(path) != tool.sha256:
            return False
    return True


def materialize_profile_tools(paths: Paths, profile: str) -> Path | None:
    """Return the read-only directory a runner of ``profile`` should mount.

    Copying is deliberate. Only the tools this profile may see are copied, so
    a tool scoped to another profile is not merely hidden from ``PATH``: its
    bytes are not in the mount at all. Global tools are included everywhere.

    The result lives under the engagement-independent ``rendered`` directory
    and is replaced atomically, so a mount never sees a partial directory. The
    copy is skipped when the existing render already matches. Returns ``None``
    when the profile has no tools, which means no mount is added at all.
    """

    selected = tools_for_profile(paths, profile)
    if not selected:
        return None
    rendered = CustomToolsManifest(
        tools=[
            CustomTool.model_validate(
                {
                    "name": tool.name,
                    "file": tool.file,
                    "sha256": tool.sha256,
                    "description": tool.description,
                }
            )
            for tool in selected
        ]
    )
    root = paths.custom_tools_dir / "rendered" / profile
    if _render_is_current(root, rendered):
        return root

    staging = paths.custom_tools_dir / f".rendered-{profile}"
    if staging.exists():
        shutil.rmtree(staging)
    (staging / "bin").mkdir(parents=True, mode=0o755)
    (staging / "share").mkdir(parents=True, mode=0o755)
    for tool in rendered.tools:
        source = paths.custom_tools_dir / tool.file
        if source.is_symlink() or not source.is_file():
            raise ConfigError(f"custom tool is missing or linked: {tool.name}")
        if _sha256(source) != tool.sha256:
            raise ConfigError(f"custom tool digest changed since it was added: {tool.name}")
        _copy_with_mode(source, staging / "bin" / tool.name, 0o755)
    _write_manifest(staging / "custom-tools.yaml", rendered)
    root.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if root.exists():
        shutil.rmtree(root)
    staging.replace(root)
    return root


def require_custom_tools(paths: Paths) -> None:
    """Refuse to start a runner when an initialized tool directory is broken.

    ``materialize_profile_tools`` returns ``None`` for an unavailable directory,
    which correctly mounts nothing. Failing closed by silence would be wrong at
    container creation time: the operator added a tool and would get a runner
    without it and no error. This raises instead, and only for a directory that
    was initialized at all, so an untouched system is unaffected.
    """

    root = paths.custom_tools_dir
    if root.is_symlink() or not root.is_dir():
        return
    problems = verify_structure(paths)
    if problems:
        raise ConfigError(
            "custom tools are initialized but invalid, refusing to start a runner "
            f"without them: {'; '.join(problems)}"
        )


def ensure_custom_tools_readable(path: Path | None, uid: int, gid: int) -> None:
    """Fail closed if the runner identity cannot traverse/read custom tools."""

    if path is None:
        return
    if path.is_symlink() or not path.is_dir():
        raise ValidationError("custom tools path must be a real directory")
    for directory in (path, path / "bin"):
        if directory.is_symlink() or not directory.is_dir():
            raise ValidationError(f"custom tools directory is missing: {directory}")
        info = directory.stat()
        if (info.st_uid != uid or info.st_gid != gid) and not info.st_mode & stat.S_IXOTH:
            raise ValidationError(
                f"{directory} is not traversable by runner {uid}:{gid}; "
                "adjust its ownership or permissions"
            )
    manifest_path = path / "custom-tools.yaml"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValidationError("custom tools manifest is missing or a symbolic link")
    info = manifest_path.stat()
    if (info.st_uid != uid or info.st_gid != gid) and not info.st_mode & stat.S_IROTH:
        raise ValidationError("custom tools manifest is not readable by the runner")
    try:
        raw: Any = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        manifest = CustomToolsManifest.model_validate(raw)
    except (OSError, yaml.YAMLError, PydanticValidationError) as exc:
        raise ValidationError(f"invalid custom tools manifest: {exc}") from exc
    for tool in manifest.tools:
        target = path / tool.file
        if target.is_symlink() or not target.is_file():
            raise ValidationError(f"custom tool is missing or linked: {tool.name}")
        info = target.stat()
        if (info.st_uid != uid or info.st_gid != gid) and not info.st_mode & (
            stat.S_IROTH | stat.S_IXOTH
        ):
            raise ValidationError(f"custom tool is not readable: {tool.name}")
