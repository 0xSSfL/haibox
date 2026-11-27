"""Compare normalized vulnerability and secret findings from image scans.

A haibox-scan-summary/v1 JSON object has api_version, image, scanned_at
(an ISO 8601 timestamp with timezone), and findings. Each finding has string
fields id, severity, package, version, and target. IDs represent an advisory
and package, or a hash of the available finding identity. Installed versions,
severity, and scan timestamps do not participate in identity. Duplicate IDs
from raw reports retain the most severe occurrence.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, TypeGuard

API_VERSION = "haibox-scan-summary/v1"
GATE_SEVERITIES = frozenset({"HIGH", "CRITICAL"})
_SEVERITY_RANK = {
    severity: rank
    for rank, severity in enumerate(("UNKNOWN", "NEGLIGIBLE", "LOW", "MEDIUM", "HIGH", "CRITICAL"))
}


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    package: str
    version: str
    target: str

    @classmethod
    def from_dict(cls, payload: object) -> Finding:
        fields = ("id", "severity", "package", "version", "target")
        if not isinstance(payload, dict) or any(
            not isinstance(payload.get(field), str) for field in fields
        ):
            raise ValueError("finding requires string id, severity, package, version, and target")
        if not payload["id"].strip() or payload["severity"] not in _SEVERITY_RANK:
            raise ValueError("invalid finding id or severity")
        return cls(*(payload[field] for field in fields))


@dataclass(frozen=True)
class ScanSummary:
    image: str
    scanned_at: str
    findings: list[Finding]
    api_version: str = API_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: object) -> ScanSummary:
        if not isinstance(payload, dict) or payload.get("api_version") != API_VERSION:
            raise ValueError("unsupported scan summary API version")
        image = payload.get("image")
        scanned_at = payload.get("scanned_at")
        entries = payload.get("findings")
        if not isinstance(image, str) or not image.strip() or not _is_timestamp(scanned_at):
            raise ValueError("scan summary requires an image and a timestamp with a timezone")
        if not isinstance(entries, list):
            raise ValueError("scan summary findings must be a list")
        findings = [Finding.from_dict(entry) for entry in entries]
        if len({finding.id for finding in findings}) != len(findings):
            raise ValueError("scan summary finding IDs must be unique")
        return cls(image, scanned_at, findings)


@dataclass(frozen=True)
class ScanDelta:
    new: list[Finding]
    resolved: list[Finding]
    unchanged: list[Finding]
    regressed_by_severity: dict[str, int]
    baseline_missing: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def delta(
    baseline: ScanSummary | None,
    current: ScanSummary,
    *,
    severities: frozenset[str] = GATE_SEVERITIES,
) -> ScanDelta:
    """Compare identities, filter results by severity, and count new findings by severity."""
    if baseline is None:
        return ScanDelta([], [], [], {}, baseline_missing=True)
    if baseline.image != current.image:
        raise ValueError(
            f"baseline is for {baseline.image!r} but the current scan is for "
            f"{current.image!r}; comparing them would invent findings"
        )

    before = {finding.id: finding for finding in baseline.findings}
    after = {finding.id: finding for finding in current.findings}
    new: list[Finding] = []
    unchanged: list[Finding] = []
    for key, finding in sorted(after.items()):
        if finding.severity not in severities:
            continue
        previous = before.get(key)
        if previous is None:
            new.append(finding)
        elif previous.severity not in severities:
            # The identity was below the gate and is now above it: the same
            # advisory got worse, which a plain set difference would miss.
            new.append(finding)
        else:
            unchanged.append(finding)
    return ScanDelta(
        new=new,
        resolved=_select(before, before.keys() - after.keys(), severities),
        unchanged=unchanged,
        regressed_by_severity=dict(Counter(finding.severity for finding in new)),
    )


def _select(
    findings: dict[str, Finding], ids: set[str], severities: frozenset[str]
) -> list[Finding]:
    return [findings[key] for key in sorted(ids) if findings[key].severity in severities]


def _is_timestamp(value: object) -> TypeGuard[str]:
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _entries(value: object) -> Iterator[dict[str, Any]]:
    if isinstance(value, list):
        yield from (entry for entry in value if isinstance(entry, dict))


def _hash_id(*identity: object) -> str:
    encoded = json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _advisory_id(primary: str, aliases: list[str]) -> str:
    candidates = sorted(alias.upper() for alias in aliases)
    for prefix in ("CVE-", "GHSA-"):
        if primary.upper().startswith(prefix):
            return primary.upper()
        preferred = next((alias for alias in candidates if alias.startswith(prefix)), "")
        if preferred:
            return preferred
    return primary


def _vulnerability(
    *,
    advisory: str,
    severity: str,
    package: str,
    version: str,
    target: str,
    identity: str,
) -> Finding:
    if not package:
        raise ValueError("scanner row has no package name")
    if severity not in _SEVERITY_RANK:
        # Silently skipping an unparseable severity would make a report look
        # clean when the scanner actually reported something.
        raise ValueError(f"scanner row has an unknown severity {severity!r}")
    finding_id = (
        f"{advisory}:{package}"
        if advisory
        else _hash_id("vulnerability", package, target, identity)
    )
    return Finding(finding_id, severity, package, version, target)


def _summary(image: str, timestamp: str, findings: Iterator[Finding]) -> ScanSummary:
    if not image:
        raise ValueError("scan report has no image name")
    best: dict[str, Finding] = {}
    for finding in findings:
        previous = best.get(finding.id)
        if previous is None or _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[previous.severity]:
            best[finding.id] = finding
    if not _is_timestamp(timestamp):
        raise ValueError("scan report has no timestamp with a timezone")
    return ScanSummary(image, timestamp, [best[key] for key in sorted(best)])


def _trivy_findings(report: dict[str, Any]) -> Iterator[Finding]:
    for result in _entries(report.get("Results")):
        target = _text(result.get("Target"))
        for entry in _entries(result.get("Vulnerabilities")):
            aliases = entry.get("VendorIDs")
            finding = _vulnerability(
                advisory=_advisory_id(
                    _text(entry.get("VulnerabilityID")),
                    [_text(alias) for alias in aliases] if isinstance(aliases, list) else [],
                ),
                severity=_text(entry.get("Severity")).upper(),
                package=_text(entry.get("PkgName")),
                version=_text(entry.get("InstalledVersion")),
                target=target,
                identity=_text(entry.get("Title")) or _text(entry.get("Description")),
            )
            yield finding
        for entry in _entries(result.get("Secrets")):
            severity = _text(entry.get("Severity")).upper()
            rule = _text(entry.get("RuleID")) or _text(entry.get("Title"))
            if not target:
                raise ValueError("secret row has no target file")
            if not rule:
                raise ValueError("secret row has no rule id or title")
            if severity not in _SEVERITY_RANK:
                raise ValueError(f"secret row has an unknown severity {severity!r}")
            line = entry.get("StartLine")
            yield Finding(
                _hash_id("secret", target, rule, line if type(line) is int else None),
                severity,
                rule,
                "",
                target,
            )


def summarise_trivy_report(report: dict[str, Any]) -> ScanSummary:
    return _summary(
        _text(report.get("ArtifactName")), _text(report.get("CreatedAt")), _trivy_findings(report)
    )


def _grype_findings(report: dict[str, Any], image: str) -> Iterator[Finding]:
    for match in _entries(report.get("matches")):
        vuln = _mapping(match.get("vulnerability"))
        artifact = _mapping(match.get("artifact"))
        target = next(
            (
                path
                for location in _entries(artifact.get("locations"))
                if (path := _text(location.get("path")))
            ),
            image,
        )
        finding = _vulnerability(
            advisory=_advisory_id(
                _text(vuln.get("id")),
                [_text(item.get("id")) for item in _entries(match.get("relatedVulnerabilities"))],
            ),
            severity=_text(vuln.get("severity")).upper(),
            package=_text(artifact.get("name")),
            version=_text(artifact.get("version")),
            target=target,
            identity=_text(vuln.get("namespace")) + ":" + _text(vuln.get("description")),
        )
        if finding is not None:
            yield finding


def summarise_grype_report(report: dict[str, Any]) -> ScanSummary:
    target = _mapping(_mapping(report.get("source")).get("target"))
    tags = target.get("tags")
    image = _text(target.get("userInput"))
    if not image and isinstance(tags, list):
        image = next((tag for entry in tags if (tag := _text(entry))), "")
    timestamp = _text(_mapping(report.get("descriptor")).get("timestamp"))
    return _summary(image, timestamp, _grype_findings(report, image))
