"""Scan normalization and scheduled gate tests with synthetic reports."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from haibox.images.delta import (
    Finding,
    ScanSummary,
    delta,
    summarise_grype_report,
    summarise_trivy_report,
)

IMAGE = "haibox/core:0.1.0"
TIME = "2026-11-18T04:23:00Z"
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "scan-delta.py"


def _finding(finding_id: str, severity: str = "HIGH", version: str = "1.0") -> Finding:
    return Finding(finding_id, severity, "libc", version, "os")


def _summary(*findings: Finding) -> ScanSummary:
    return ScanSummary(IMAGE, TIME, list(findings))


def test_no_baseline_does_not_classify_findings_as_new() -> None:
    result = delta(None, _summary(_finding("new", "CRITICAL")))
    assert result.baseline_missing
    assert result.new == result.resolved == result.unchanged == []
    assert result.regressed_by_severity == {}


def test_delta_compares_findings_by_id_and_counts_regressions_by_severity() -> None:
    baseline = _summary(
        _finding("gone"),
        _finding("still-present"),
        _finding("more-severe", "MEDIUM"),
        _finding("less-severe"),
    )
    new_critical = _finding("new-critical", "CRITICAL")
    new_high = _finding("new-high")
    new_low = _finding("new-low", "LOW")
    upgraded = _finding("more-severe", "CRITICAL")
    updated = _finding("still-present", version="2.0")
    current = _summary(
        new_high, updated, new_low, new_critical, upgraded, _finding("less-severe", "LOW")
    )
    result = delta(baseline, current)
    assert not result.baseline_missing
    assert result.new == [new_critical, new_high]
    assert result.resolved == [_finding("gone")]
    assert result.unchanged == [upgraded, updated]
    assert result.regressed_by_severity == {"CRITICAL": 1, "HIGH": 1}
    assert delta(baseline, current, severities=frozenset({"LOW"})).new == [new_low]
    assert delta(current, current).new == []


@pytest.mark.parametrize(
    "updates",
    [
        {"api_version": "wrong"},
        {"image": ""},
        {"scanned_at": "yesterday"},
        {"scanned_at": "2026-11-18T04:23:00"},
        {"findings": {}},
        {"findings": [None]},
        {"findings": [{"id": "missing fields"}]},
        {"findings": [dict(_summary(_finding("x")).to_dict()["findings"][0], severity="bad")]},
        {"findings": _summary(_finding("duplicate"), _finding("duplicate")).to_dict()["findings"]},
    ],
)
def test_scan_summary_validates_input(updates: dict) -> None:
    valid = _summary(_finding("valid"))
    assert ScanSummary.from_dict(valid.to_dict()) == valid
    with pytest.raises(ValueError):
        ScanSummary.from_dict({**valid.to_dict(), **updates})


def _trivy_report(*vulnerabilities: object, target: str = "debian") -> dict:
    return {
        "ArtifactName": IMAGE,
        "CreatedAt": TIME,
        "Results": [
            None,
            {
                "Target": target,
                "Vulnerabilities": list(vulnerabilities),
                "Secrets": ["invalid", {"RuleID": "test-key", "Severity": "LOW", "StartLine": 7}],
            },
        ],
    }


def _trivy_vuln(**changes: object) -> dict:
    return {
        "VulnerabilityID": "CVE-2026-1000",
        "PkgName": "libc",
        "InstalledVersion": "1.0",
        "Severity": "HIGH",
        **changes,
    }


def test_trivy_summary_uses_advisory_package_ids_and_retains_highest_severity() -> None:
    report = _trivy_report(
        _trivy_vuln(),
        _trivy_vuln(Severity="CRITICAL"),
        _trivy_vuln(PkgName="curl", Severity="medium"),
        _trivy_vuln(VulnerabilityID="", Title="unnamed vulnerability"),
        _trivy_vuln(PkgName=None),
        "invalid",
    )
    summary = summarise_trivy_report(report)
    assert summary.image == IMAGE
    assert summary.scanned_at == TIME
    known_curl, known_libc, *hashed = summary.findings
    assert known_libc == Finding("CVE-2026-1000:libc", "CRITICAL", "libc", "1.0", "debian")
    assert known_curl == Finding("CVE-2026-1000:curl", "MEDIUM", "curl", "1.0", "debian")
    assert len(hashed) == 2
    assert all(finding.id.startswith("sha256:") for finding in hashed)
    assert any(finding.package == "test-key" for finding in hashed)
    assert ScanSummary.from_dict(summary.to_dict()) == summary

    changed = summarise_trivy_report(
        _trivy_report(
            _trivy_vuln(InstalledVersion="2.0", Severity="LOW"),
            _trivy_vuln(VulnerabilityID="", InstalledVersion="2.0", Title="unnamed vulnerability"),
        )
    )
    assert {finding.id for finding in changed.findings} == {known_libc.id, *(f.id for f in hashed)}


def _grype_report(*matches: object) -> dict:
    return {
        "source": {"type": "image", "target": {"userInput": IMAGE}},
        "descriptor": {"timestamp": TIME},
        "matches": list(matches),
    }


def test_grype_summary_prefers_related_cve_and_preserves_target() -> None:
    summary = summarise_grype_report(
        _grype_report(
            {
                "vulnerability": {"id": "GHSA-exam-ple1-0000", "severity": "High"},
                "relatedVulnerabilities": [None, {"id": "CVE-2026-1000"}],
                "artifact": {"name": "libc", "version": "1.0", "locations": [{"path": "/lib"}]},
            },
            {
                "vulnerability": {"severity": "Low", "namespace": "test"},
                "artifact": {"name": "curl"},
            },
            {"vulnerability": {}, "artifact": []},
            None,
        )
    )
    assert summary.image == IMAGE
    assert summary.scanned_at == TIME
    known, unknown = summary.findings
    assert known == Finding("CVE-2026-1000:libc", "HIGH", "libc", "1.0", "/lib")
    assert unknown.id.startswith("sha256:")
    assert unknown.target == IMAGE
    assert unknown.version == ""
    assert known.id == summarise_trivy_report(_trivy_report(_trivy_vuln())).findings[0].id


@pytest.mark.parametrize(
    ("summarise", "report"),
    [
        (summarise_trivy_report, {"Results": [{"Vulnerabilities": {}, "Secrets": 8}]}),
        (summarise_trivy_report, {}),
        (summarise_grype_report, {"matches": [None, {"vulnerability": []}], "source": 5}),
        (summarise_grype_report, {}),
    ],
)
def test_summarisers_skip_malformed_entries(summarise, report: dict) -> None:
    summary = summarise(report)
    assert summary.findings == []
    assert ScanSummary.from_dict(summary.to_dict()) == summary


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def test_scan_delta_cli_exit_codes_with_and_without_baseline(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    report = tmp_path / "trivy.json"
    report.write_text(json.dumps(_trivy_report(_trivy_vuln())), encoding="utf-8")
    args = ["--baseline", str(baseline), "--current", str(report)]
    first = _run(*args)
    assert first.returncode == 0
    assert "no baseline" in first.stdout

    baseline.write_text(json.dumps(_summary().to_dict()), encoding="utf-8")
    regressed = _run(*args, "--json")
    assert regressed.returncode == 1
    assert json.loads(regressed.stdout)["regressed_by_severity"] == {"HIGH": 1}

    baseline.write_text(report.read_text(encoding="utf-8"), encoding="utf-8")
    unchanged = _run(*args, "--json")
    assert unchanged.returncode == 0
    assert json.loads(unchanged.stdout)["new"] == []

    baseline.write_text("invalid", encoding="utf-8")
    assert _run(*args).returncode == 2
