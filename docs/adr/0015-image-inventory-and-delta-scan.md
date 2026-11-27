# ADR-0015: Image inventory and the scheduled delta scan gate

- Status: Accepted; implemented with unit coverage. No image build, scan, or
  workflow run has been performed.
- Date: 2026-11-17
- Related: ADR-0013 (evidence chain), ADR-0014 (workflow), `docs/image-catalog.md`,
  `docs/image-validation.md`

## Context

Two supply-chain properties were missing.

1. **No machine-readable inventory.** The manifest pins every tool, but the
   built image had no artifact saying what it actually contains. Drift between
   manifest and image was invisible, and a scanner finding could not be
   attributed to a declared tool version.
2. **A green gate decays silently.** The catalog images carry unresolved
   HIGH/CRITICAL findings that Debian has not fixed. A gate that fails on the
   absolute count is red forever and therefore ignored; a scheduled rebuild with
   a *delta* gate fails only on regressions, which is the signal that matters.

## Decision

### The inventory is derived from the manifest and never hand-written

`haibox.images.inventory` builds an `Inventory` (`haibox-inventory/v1`) from
`ImageManifest`: image name and version, base, a canonical manifest digest, and
one entry per tool (name, version, source, checksum, licence, install path,
verify command). The inventory digest excludes timestamps, so the same manifest
always produces the same digest.

`haibox image inventory <name>` prints it, optionally writes it to a private
file (refusing a symlink target), and audits `image.inventory` with the digest.
`ImageTool` gains optional `source`, `checksum`, `licence`, and `install_path`
fields; an empty value is honest, not a placeholder.

### Version drift is opt-in per tool

`image verify` now frames each tool's verify output with a random marker,
attributes output to the tool that produced it, and can assert that the pinned
version appears in that output.

The assertion is opt-in via `ImageTool.verify_version` (default false) because
most catalog `verify` commands are liveness probes — `command -v whois`,
`test -x /usr/bin/dirb`, `test -d /opt/nuclei-templates` — whose output cannot
contain a version. Enabling the assertion for those tools would fail a healthy
image, which is a regression in the recorded `image verify` behaviour. A
manifest enables it only after a real `image verify` run showed the exact pin.

### The delta gate compares against a committed baseline

`haibox.images.delta` defines `haibox-scan-summary/v1` with a stable finding id
(CVE/GHSA plus package, or a hash of the identity when no id exists), normalises
Trivy and Grype JSON, and computes `new`, `resolved`, `unchanged`. With no
baseline it reports `baseline_missing` and does not fail, so the first
scheduled run cannot be a false alarm.

Two properties keep the comparison honest:

- **A severity increase is new.** An advisory that was MEDIUM in the baseline
  and is CRITICAL now keeps its identity, so a set difference would call it
  unchanged. Any crossing from outside the gate severities into them is
  reported as new.
- **A malformed input is an error, not a clean scan.** A row with no package
  name or an unreadable severity raises instead of being dropped, because a
  dropped row would make a scan look clean; secret rows are held to the same
  rule (target, rule id, severity). Structural junk (a `null` where a list
  belongs) is still ignored. A baseline for a different image is refused rather
  than compared, and `scan-delta.py` reports that as exit 2 so the workflow
  cannot mistake a configuration error for a new finding.

`scripts/scan-delta.py` is a thin CLI over it: exit 0 when there are no new
HIGH/CRITICAL findings or no baseline, exit 1 when there are.

`.github/workflows/rebuild-scan.yml` runs weekly and on dispatch: dedicated
`haibox` Docker context, `image build --reuse-dependencies`, a pinned Trivy
(with a checksum-verified download), an OS-package coverage assertion that
calls the application's own rule through `scripts/check-os-coverage.py` (a
second `jq` expression had already dropped the package-manager check) with the
scanner's stderr, because Trivy reports an unsupported OS there and not in the
report, the
delta against `images/<name>/scan-baseline.json` when present, and the full
reports plus deltas uploaded as artifacts on every outcome. An image without a
baseline emits a `::warning::` and a step-summary line saying the gate is
inactive for it: a green run without a baseline is not evidence that an image
did not change. The Docker-context step is idempotent. The workflow has
read-only repository permissions, uses no secrets, and pins third-party actions
by major tag like the other two workflows in this repository — pinning them by
commit SHA is a follow-up for all three together, not a change made here.

No baseline file is committed. Committing one without a real scan would be a
fabricated baseline.

## Consequences

- Drift between manifest and image is detectable per tool, and its output is
  attributed to the right tool.
- The scheduled job can fail on a regression while the absolute gate stays red
  for known, unfixable findings.
- Adding `source`/`checksum`/`licence` to a manifest is now meaningful; filling
  them in is follow-up work, not a blocker.

## Limits

- The inventory is derived from the manifest. It states what the manifest
  *declares*; only `image verify` plus the version assertion (when enabled)
  touches the built image.
- No baseline exists yet, so today the workflow reports rather than gates.
- The workflow has never run on GitHub Actions. `jq` availability, the
  `trivyignore.yaml` flag path, the secret scanner's finding shape in the delta
  summariser, and Docker-in-Actions behaviour are all unverified.
- `--reuse-dependencies` deliberately keeps a previously scanned base; a
  dependency rebuild changes the digest and invalidates scan evidence.

## Verification

Unit tests cover: inventory shape and canonical digests, digest sensitivity to
tool changes, metadata validation, `compare_inventories` cases, the
parser's strictness (`v2.3.0` does not match `v2.3.01`, `-rc1`, or `.1`), the
opt-in rule (a liveness probe is never a drift failure), all six catalog
manifests still parsing, the CLI inventory command including the symlink
refusal, drift attribution to the correct tool, script framing with stderr
merged, delta with and without a baseline, new/resolved/unchanged, severity
filtering, stable ids, a below-gate to above-gate escalation counted as new, a
refusal to compare different images, and malformed rows raising instead of
producing a clean summary.

**Not verified:** no image was built, no scanner ran, and the workflow did not
execute. `docs/image-catalog.md` and `docs/image-validation.md` are unchanged
for exactly that reason.
