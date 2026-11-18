#!/usr/bin/env python3
"""Compare image scan reports with uv run python scripts/scan-delta.py."""

from __future__ import annotations

import argparse
import json
from contextlib import suppress
from pathlib import Path

from haibox.images.delta import (
    ScanSummary,
    delta,
    summarise_grype_report,
    summarise_trivy_report,
)


def _load(path: Path) -> ScanSummary:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        if "api_version" in payload:
            return ScanSummary.from_dict(payload)
        if isinstance(payload.get("Results"), list):
            return summarise_trivy_report(payload)
        if isinstance(payload.get("matches"), list):
            return summarise_grype_report(payload)
    raise ValueError(f"{path} is not a scan summary, Trivy report, or Grype report")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="Optional baseline scan summary or report.")
    parser.add_argument("--current", type=Path, required=True, help="Current summary or report.")
    parser.add_argument("--json", action="store_true", help="Print the delta as JSON.")
    args = parser.parse_args()

    try:
        current = _load(args.current)
        baseline = None
        if args.baseline is not None:
            with suppress(FileNotFoundError):
                baseline = _load(args.baseline)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    try:
        result = delta(baseline, current)
    except ValueError as exc:
        # Comparing a baseline for another image is a configuration error, not a
        # regression: exit 2 so the workflow does not report new findings.
        parser.error(str(exc))
    if args.json:
        print(json.dumps({"image": current.image, **result.to_dict()}, indent=2))
    elif result.baseline_missing:
        print(f"{current.image}: no baseline; skipping the delta gate")
    else:
        print(f"{current.image}: {len(result.new)} new HIGH/CRITICAL finding(s)")
        for finding in result.new:
            print(f"{finding.severity} {finding.id} ({finding.target})")
    return int(bool(result.new))


if __name__ == "__main__":
    raise SystemExit(main())
