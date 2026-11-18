"""Verify an image by running its manifest commands in an ephemeral container."""

from __future__ import annotations

from uuid import uuid4

from haibox.errors import ImageError
from haibox.images.catalog import ImageCatalog
from haibox.images.inventory import parse_version_output
from haibox.models import ImageManifest
from haibox.runtime.base import ContainerRuntime


def verification_script(manifest: ImageManifest, marker: str) -> str:
    lines = ["set -eu", 'test "$(id -u)" -ne 0']
    if any(tool.name == "nuclei-templates" for tool in manifest.tools):
        lines.append("test -r /opt/nuclei-templates")
    boundary = f"printf '\\n%s\\n' '{marker}'"
    lines.append(boundary)
    for tool in manifest.tools:
        # Merge both output streams per tool. A subshell keeps the boundary
        # printing independent of any shell state changed by the command.
        lines.extend(("(", tool.verify, ") 2>&1", boundary))
    return "\n".join(lines)


class ImageVerifier:
    def __init__(self, catalog: ImageCatalog, runtime: ContainerRuntime) -> None:
        self.catalog = catalog
        self.runtime = runtime

    def verify(self, manifest: ImageManifest, *, timeout: int = 600) -> str:
        image = self.catalog.image_ref(manifest)
        marker = f"haibox-verify-{uuid4().hex}"
        result = self.runtime.run_ephemeral(
            image,
            ["-c", verification_script(manifest, marker)],
            timeout=timeout,
            entrypoint="/bin/sh",
        )
        marker_line = f"\n{marker}\n"
        if not result.ok:
            detail = "\n".join((result.stdout.replace(marker_line, ""), result.stderr)).strip()
            raise ImageError(
                f"image verification failed for {image} "
                f"(exit {result.exit_code}): {detail[-4000:]}"
            )
        parts = result.stdout.split(marker_line)
        if len(parts) != len(manifest.tools) + 2 or parts[0] or parts[-1]:
            raise ImageError(f"image verification output was incomplete for {image}")
        outputs = parts[1:-1]
        drift = [
            f"{tool.name} (expected {tool.version})"
            for tool, output in zip(manifest.tools, outputs, strict=True)
            if not parse_version_output(tool, output)
        ]
        if drift:
            raise ImageError(f"image version drift for {image}: {', '.join(drift)}")
        return "".join(outputs)
