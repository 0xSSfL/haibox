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
COVERAGE = Path(__file__).resolve().parents[2] / "scripts" / "check-os-coverage.py"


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
    # "more-severe" went MEDIUM -> CRITICAL: the identity already existed, but a
    # plain set difference would have called it unchanged and missed the gate.
    assert result.new == [upgraded, new_critical, new_high]
    assert result.resolved == [_finding("gone")]
    assert result.unchanged == [updated]
    assert result.regressed_by_severity == {"CRITICAL": 2, "HIGH": 1}
    # Under a LOW gate, "less-severe" crossed from above the gate to inside it,
    # so it is reported as newly gated too.
    lower_gate = delta(baseline, current, severities=frozenset({"LOW"}))
    assert lower_gate.new == [_finding("less-severe", "LOW"), new_low]
    assert delta(current, current).new == []


def test_delta_refuses_to_compare_different_images() -> None:
    baseline = _summary(_finding("a"))
    current = ScanSummary("haibox/full:0.1.0", TIME, [_finding("a")])

    with pytest.raises(ValueError, match="baseline is for"):
        delta(baseline, current)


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
            None,
        )
    )
    assert summary.image == IMAGE
    assert summary.scanned_at == TIME
    known, low = summary.findings
    assert known == Finding("CVE-2026-1000:libc", "HIGH", "libc", "1.0", "/lib")
    assert low.severity == "LOW"
    assert low.target == IMAGE
    assert known.id == summarise_trivy_report(_trivy_report(_trivy_vuln())).findings[0].id


@pytest.mark.parametrize(
    ("summarise", "report"),
    [
        (
            summarise_trivy_report,
            {"ArtifactName": IMAGE, "CreatedAt": TIME, "Results": [None, "x", {}]},
        ),
        (
            summarise_grype_report,
            {
                "source": {"target": {"userInput": IMAGE}},
                "descriptor": {"timestamp": TIME},
                "matches": [None, "x"],
            },
        ),
    ],
)
def test_summarisers_ignore_structural_junk(summarise, report: dict) -> None:
    summary = summarise(report)

    assert summary.findings == []
    assert ScanSummary.from_dict(summary.to_dict()) == summary


@pytest.mark.parametrize(
    ("summarise", "report", "message"),
    [
        (
            summarise_trivy_report,
            {"ArtifactName": IMAGE,
             "Results": [{"Vulnerabilities": [{"PkgName": "libc", "Severity": "HIGH"}]}]},
            "no timestamp",
        ),
        (
            summarise_trivy_report,
            {"CreatedAt": TIME, "Results": []},
            "no image name",
        ),
        (
            summarise_trivy_report,
            {"ArtifactName": IMAGE, "CreatedAt": TIME,
             "Results": [{"Vulnerabilities": [{"PkgName": "libc", "Severity": ""}]}]},
            "unknown severity",
        ),
        (
            summarise_trivy_report,
            {"ArtifactName": IMAGE, "CreatedAt": TIME,
             "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]},
            "no package name",
        ),
        (
            summarise_grype_report,
            {"source": {"target": {"userInput": IMAGE}}, "descriptor": {"timestamp": TIME},
             "matches": [{"vulnerability": {"severity": ""}, "artifact": {"name": "libc"}}]},
            "unknown severity",
        ),
    ],
)
def test_a_malformed_row_is_an_error(summarise, report: dict, message: str) -> None:
    # Dropping an unreadable row would report "no new findings" for a scan that
    # did find something.
    with pytest.raises(ValueError, match=message):
        summarise(report)


def _coverage(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(COVERAGE), *args], capture_output=True, text=True
    )


def test_coverage_script_reuses_the_application_rule(tmp_path: Path) -> None:
    report = {
        "ArtifactName": IMAGE,
        "CreatedAt": TIME,
        "Metadata": {"OS": {"Family": "debian", "Name": "13.2"}},
        "Results": [
            {
                "Target": "haibox/core:0.1.0 (debian 13.2)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Packages": [{"Name": "libc6"}],
            }
        ],
    }
    covered = tmp_path / "covered.json"
    covered.write_text(json.dumps(report), encoding="utf-8")
    assert _coverage(str(covered)).returncode == 0

    # Same report with the package-manager type removed: `image scan` rejects it,
    # so the workflow must too.
    broken = json.loads(covered.read_text(encoding="utf-8"))
    broken["Results"][0]["Type"] = ""
    uncovered = tmp_path / "uncovered.json"
    uncovered.write_text(json.dumps(broken), encoding="utf-8")
    result = _coverage(str(uncovered))
    assert result.returncode == 1
    assert "package manager type" in result.stderr

    assert _coverage().returncode == 2
    assert _coverage(str(tmp_path / "missing.json")).returncode == 2

    # Trivy reports an unsupported OS on stderr; the rule needs that input.
    report.pop("Metadata")
    uncovered_os = tmp_path / "unsupported.json"
    uncovered_os.write_text(json.dumps(report), encoding="utf-8")
    assert _coverage(str(uncovered_os)).returncode == 1
    stderr_file = tmp_path / "trivy.stderr"
    stderr_file.write_text("FATAL unsupported os\n", encoding="utf-8")
    result = _coverage(str(uncovered_os), str(stderr_file))
    assert result.returncode == 1
    assert "unsupported" in result.stderr.lower()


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

    # A baseline for another image is a configuration error, not a regression.
    other = ScanSummary("haibox/full:0.1.0", TIME, []).to_dict()
    baseline.write_text(json.dumps(other), encoding="utf-8")
    mismatch = _run(*args)
    assert mismatch.returncode == 2
    assert "baseline is for" in mismatch.stderr
