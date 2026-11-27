"""Every public module must import on its own.

``haibox.policy.nftables`` used to import ``haibox.runtime.process`` eagerly,
which pulls in ``haibox.runtime`` -> ``haibox.runtime.docker_cli`` -> back into
``haibox.policy.nftables``.  The cycle resolved only when ``haibox.runtime``
happened to be imported first, so ``import haibox.policy`` failed in a fresh
interpreter while the whole test suite (which starts at ``haibox.cli.app``)
stayed green.  A subprocess is the only way to observe this: an in-process test
inherits whatever the test session already imported.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

MODULES = (
    "haibox",
    "haibox.cli.app",
    "haibox.gui",
    "haibox.policy",
    "haibox.policy.nftables",
    "haibox.policy.scope_rules",
    "haibox.runtime",
    "haibox.runtime.docker_cli",
    "haibox.scope",
)


@pytest.mark.parametrize("module", MODULES)
def test_module_imports_in_a_fresh_interpreter(module: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr


def test_policy_package_exposes_the_policy_class() -> None:
    """The re-export must work without importing ``haibox.runtime`` first."""

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from haibox.policy import NftablesPolicy; print(NftablesPolicy.__name__)",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "NftablesPolicy"
