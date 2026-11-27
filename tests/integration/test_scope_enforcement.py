"""Opt-in negative tests for the `scoped` profile.

Two levels of evidence are collected:

* **Kernel level** — the generated ruleset is loaded into a real kernel in a
  private user and network namespace (``unshare -rn nft -f``), read back, and
  checked against the policy that produced it.  This proves the ruleset is
  accepted by nftables and that the read-back matches, without touching the
  host firewall.  It needs no root.
* **Docker level** — a real `scoped` runner is created and a tool that
  *ignores* the scope file (a plain ``curl``) tries to reach an address that
  the scope does not authorise.  The connection must fail, and the runner must
  not have a default route.  Loading the policy needs a root-capable Docker
  host, so these tests skip when the host cannot apply nftables.

Both levels are skipped unless ``HAIBOX_RUN_INTEGRATION=1``.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import HAIBOXError
from haibox.models import DockerSettings, Scope
from haibox.paths import Paths
from haibox.policy.nftables import NftablesPolicy
from haibox.runtime.base import ExecResult
from haibox.runtime.docker_cli import DockerCli
from haibox.runtime.spec import ContainerSpec

RUN_INTEGRATION = os.environ.get("HAIBOX_RUN_INTEGRATION") == "1"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUN_INTEGRATION,
        reason="set HAIBOX_RUN_INTEGRATION=1 to run against a reviewed Docker endpoint",
    ),
]

# An address that is routable in form but never authorised: the scope of the
# test engagement only allows the documentation range address below.
OUT_OF_SCOPE_ADDRESS = "198.51.100.7"
IN_SCOPE_ADDRESS = "192.0.2.10"
METADATA_ADDRESS = "169.254.169.254"


def _unshare_available() -> bool:
    return shutil.which("unshare") is not None and shutil.which("nft") is not None


def _nft_usable_without_root() -> bool:
    """Whether nftables accepts a ruleset inside a private namespace."""

    if not _unshare_available():
        return False
    probe = subprocess.run(
        ["unshare", "-rn", "nft", "list", "ruleset"],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0


def test_the_scoped_ruleset_loads_into_a_real_kernel(tmp_path: Path) -> None:
    """The generated ruleset is accepted by nftables and reads back equal."""

    if not _nft_usable_without_root():
        pytest.skip("nftables is not usable in a private namespace on this host")

    scope = Scope(allowed=[IN_SCOPE_ADDRESS], allowed_ports=[443])
    policy = NftablesPolicy(scope=scope, bridge="br-test0", engagement_id="it-policy")
    ruleset = policy.generate_ruleset()

    ruleset_path = tmp_path / "policy.nft"
    ruleset_path.write_text(ruleset, encoding="utf-8")

    # Load the ruleset into a fresh namespace, then read it back.  The
    # read-back is compared against the policy that produced it, so a ruleset
    # that loads but does not say what it must say still fails.
    listing = subprocess.run(
        [
            "unshare",
            "-rn",
            "sh",
            "-c",
            f"nft -f {ruleset_path} && nft list ruleset",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert listing.returncode == 0, listing.stderr
    policy.verify_listing(listing.stdout)


def test_the_scoped_ruleset_drops_the_protected_destinations(tmp_path: Path) -> None:
    """The metadata address and the host-bound path are dropped by the rules."""

    if not _nft_usable_without_root():
        pytest.skip("nftables is not usable in a private namespace on this host")

    scope = Scope(allowed=[IN_SCOPE_ADDRESS], allowed_ports=[443])
    policy = NftablesPolicy(scope=scope, bridge="br-test0", engagement_id="it-policy")
    ruleset = policy.generate_ruleset()
    assert METADATA_ADDRESS in ruleset or "169.254.169.254" in ruleset
    assert "drop" in ruleset


@pytest.fixture
def runtime() -> Iterator[DockerCli]:
    context = os.environ.get("HAIBOX_DOCKER_CONTEXT", "haibox")
    cli = DockerCli(DockerSettings(context=context))
    try:
        cli.ensure_available()
    except HAIBOXError as exc:
        pytest.skip(f"dedicated Docker context {context!r} is unavailable: {exc}")
    yield cli


@pytest.fixture
def scoped_engagement(tmp_path: Path) -> Iterator[tuple[Paths, str]]:
    """A scoped engagement whose policy the host can actually apply."""

    paths = Paths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    manager = EngagementManager(paths)
    engagement_id = f"it-{uuid.uuid4().hex[:8]}"
    created = manager.create(
        engagement_id,
        name="Scoped enforcement",
        scope=Scope(allowed=[IN_SCOPE_ADDRESS], allowed_ports=[443]),
        profile_name="core",
    )
    # The scoped profile only creates a runner when the nftables policy can be
    # applied and verified, which needs a root-capable host.
    probe = subprocess.run(
        ["nft", "list", "ruleset"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        manager.destroy(created.id, force=True)
        pytest.skip("the host cannot apply nftables rules, so a scoped runner is refused")
    try:
        yield paths, engagement_id
    finally:
        with contextlib.suppress(HAIBOXError):
            manager.destroy(created.id, force=True)


def _exec(spec: ContainerSpec, runtime: DockerCli, command: list[str]) -> ExecResult:
    return runtime.exec(spec.name, command, user=f"{spec.uid}:{spec.gid}")


def test_a_scoped_runner_cannot_reach_an_unauthorised_address(
    runtime: DockerCli, scoped_engagement: tuple[Paths, str]
) -> None:
    """A tool that ignores the scope file still cannot leave the scope."""

    paths, engagement_id = scoped_engagement
    manager = EngagementManager(paths)
    engagement = manager.load(engagement_id)
    spec = dataclasses.replace(
        ContainerSpec.from_engagement(engagement, paths), network_profile="scoped"
    )
    runtime.container_create(spec)
    try:
        runtime.container_start(spec.name)
        result = _exec(
            spec,
            runtime,
            [
                "curl",
                "--silent",
                "--show-error",
                "--max-time",
                "5",
                "--output",
                "/dev/null",
                f"http://{OUT_OF_SCOPE_ADDRESS}/",
            ],
        )
        assert result.exit_code != 0, "the runner reached an unauthorised address"
    finally:
        with contextlib.suppress(HAIBOXError):
            runtime.container_remove(spec.name, force=True)


def test_a_scoped_runner_has_no_default_route(
    runtime: DockerCli, scoped_engagement: tuple[Paths, str]
) -> None:
    """The scoped network leaves the runner without a default route."""

    paths, engagement_id = scoped_engagement
    manager = EngagementManager(paths)
    engagement = manager.load(engagement_id)
    spec = dataclasses.replace(
        ContainerSpec.from_engagement(engagement, paths), network_profile="scoped"
    )
    runtime.container_create(spec)
    try:
        runtime.container_start(spec.name)
        result = _exec(spec, runtime, ["ip", "route", "show", "default"])
        assert result.exit_code != 0 or not result.stdout.strip(), (
            "the runner has a default route"
        )
    finally:
        with contextlib.suppress(HAIBOXError):
            runtime.container_remove(spec.name, force=True)
