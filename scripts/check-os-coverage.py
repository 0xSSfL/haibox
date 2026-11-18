#!/usr/bin/env python3
"""Fail when a Trivy report does not prove OS package coverage.

The rebuild workflow previously re-expressed this rule in `jq`, and the copy
drifted: it stopped checking the package-manager type that `image scan`
requires. This wrapper exists so the workflow reuses the application's rule
instead of maintaining a second one.

Exit codes: 0 covered, 1 not covered (reason on stderr), 2 usage or read error.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from haibox.images.scan import trivy_coverage_problem


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {Path(argv[0]).name} REPORT.json", file=sys.stderr)
        return 2
    try:
        with Path(argv[1]).open(encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read {argv[1]}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print(f"{argv[1]} is not a Trivy report object", file=sys.stderr)
        return 2
    problem = trivy_coverage_problem(report, "")
    if problem:
        print(problem, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
