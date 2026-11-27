"""Image catalog, build, verification, and scan commands."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import typer
import yaml
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from haibox.cli import ui
from haibox.cli.context import get_context
from haibox.errors import ImageError
from haibox.images.builder import ImageBuilder
from haibox.images.catalog import ImageCatalog
from haibox.images.inventory import inventory_for
from haibox.images.scan import ImageScanner
from haibox.images.verify import ImageVerifier

image_app = typer.Typer(help="Inspect and build HAIBOX images.")
console = Console()


def _catalog() -> ImageCatalog:
    return ImageCatalog()


@image_app.command("list")
def image_list() -> None:
    """List image definitions in the repository."""

    catalog = _catalog()
    manifests = catalog.list()
    if not manifests:
        console.print(f"No image definitions under {catalog.root}")
        return
    table = Table(box=box.ROUNDED, border_style="haibox.border")
    table.add_column("Image", style="bold white")
    table.add_column("Version", style="haibox.value")
    table.add_column("Status")
    table.add_column("Image reference", style="haibox.muted")
    table.add_column("Depends on", style="haibox.info")
    table.add_column("Tools", style="haibox.value")
    for manifest in manifests.values():
        if manifest.status == "active":
            status_style = "[haibox.ok]Active[/haibox.ok]"
        else:
            status_style = "[haibox.warn]Experimental[/haibox.warn]"
        table.add_row(
            escape(manifest.name),
            escape(manifest.version),
            status_style,
            escape(manifest.image_ref),
            escape(", ".join(manifest.depends_on) or "-"),
            str(len(manifest.tools)),
        )
    ui.get_console().print("[haibox.section]▸ Available images[/haibox.section]")
    ui.get_console().print(table)


@image_app.command("inspect")
def image_inspect(
    name: str = typer.Argument(..., help="Image definition name."),
) -> None:
    """Print an image manifest."""

    manifest = _catalog().load(name)
    typer.echo(yaml.safe_dump(manifest.model_dump(mode="json"), sort_keys=False))


def _write_inventory(path: Path, payload: str) -> None:
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ImageError(f"inventory output must be a regular file: {path}")
            os.fchmod(fd, 0o600)
            handle.truncate(0)
            handle.write(payload)
    except OSError as exc:
        raise ImageError(f"cannot write inventory to {path}: {exc}") from exc


@image_app.command("inventory")
def image_inventory(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Image definition name."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON instead of YAML."),
    output: Path | None = typer.Option(None, "--output", help="Also write the inventory as JSON."),
) -> None:
    """Print the pinned tool inventory for an image."""

    obj = get_context(ctx)
    inventory = inventory_for(_catalog().load(name))
    payload = inventory.to_dict()
    encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if output is not None:
        _write_inventory(output, encoded)
    obj.audit("image.inventory", data={"name": inventory.image, "digest": inventory.digest})
    typer.echo(encoded if json_output or obj.json_output else yaml.safe_dump(payload), nl=False)


@image_app.command("build")
def image_build(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Image definition name."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Disable the Docker build cache."),
    platform: str | None = typer.Option(None, "--platform", help="Target platform."),
    reuse_dependencies: bool = typer.Option(
        False,
        "--reuse-dependencies",
        help="Reuse local dependency images instead of rebuilding them.",
    ),
) -> None:
    """Build an image from its pinned manifest."""

    obj = get_context(ctx)
    catalog = _catalog()
    manifest = catalog.load(name)
    runtime = obj.get_runtime()
    runtime.ensure_available()
    output = ImageBuilder(catalog, runtime).build(
        manifest,
        no_cache=no_cache,
        platform=platform,
        reuse_existing=reuse_dependencies,
    )
    obj.audit("image.built", data={"name": name, "image": manifest.image_ref})
    if output:
        typer.echo(output)
    console.print(f"Built [bold]{manifest.image_ref}[/bold]")


@image_app.command("verify")
def image_verify(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Image definition name."),
    timeout: int = typer.Option(600, "--timeout", help="Verification timeout in seconds."),
) -> None:
    """Run the manifest verification commands in an ephemeral container."""

    obj = get_context(ctx)
    catalog = _catalog()
    manifest = catalog.load(name)
    runtime = obj.get_runtime()
    runtime.ensure_available()
    output = ImageVerifier(catalog, runtime).verify(manifest, timeout=timeout)
    obj.audit("image.verified", data={"name": name, "image": manifest.image_ref})
    if output:
        typer.echo(output)
    console.print(f"Verified [bold]{manifest.image_ref}[/bold]")


@image_app.command("scan")
def image_scan(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Image definition name."),
    timeout: int = typer.Option(1800, "--timeout", help="Scan timeout in seconds."),
) -> None:
    """Scan a built image with Trivy, falling back to Grype when needed."""

    obj = get_context(ctx)
    catalog = _catalog()
    manifest = catalog.load(name)
    ignorefile = catalog.scan_ignorefile(manifest)
    result = ImageScanner().scan(
        manifest.image_ref, timeout=timeout, ignorefile=ignorefile
    )
    obj.audit(
        "image.scanned",
        data={
            "name": name,
            "image": manifest.image_ref,
            "tool": result.tool,
            "exit_code": result.exit_code,
            "covered": result.covered,
            "findings": result.findings,
            "error": result.error,
            "ignorefile": str(ignorefile) if ignorefile else None,
        },
    )
    if result.output:
        typer.echo(result.output)
    if not result.ok:
        if result.error:
            raise ImageError(
                f"scanner {result.tool} failed for {manifest.image_ref}: "
                f"{result.error}"
            )
        if not result.covered:
            raise ImageError(
                f"scanner {result.tool} did not scan OS packages for "
                f"{manifest.image_ref}; the image OS is unsupported or not detected"
            )
        raise ImageError(
            f"scanner {result.tool} reported {result.findings} HIGH/CRITICAL "
            f"finding(s) or failed (exit {result.exit_code})"
        )
    console.print(f"Scan completed for [bold]{manifest.image_ref}[/bold]")
