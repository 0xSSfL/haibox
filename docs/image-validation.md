# Image validation: Web Security

This document records how the Web Security image is built, verified, scanned,
and probed. Results are appended for each validated build; do not treat a
procedure as a result.

## Build inputs

| Input | Value |
|---|---|
| Image | `haibox/web-security:0.1.0` |
| Base | `debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2` |
| Debian snapshot | `20261108T000000Z` via `snapshot-cloudflare.debian.org` |
| Go builder | `golang:1.26-bookworm@sha256:23ce71337b726608afb1bc00986e630a05034a87a87ea1fc2cd1ae5cf33387eb` |
| Nuclei templates | commit `79fb682760ab3d5b0e22afbb44709353cbebf023` |
| Go module requirements | `images/web-security/gomod/<tool>.go.mod` and `.go.sum`, committed |

The Cloudflare snapshot mirror is used because `snapshot.debian.org` returned
`504 Gateway Timeout` for package indices during the first attempts. It serves
the same pinned snapshot; apt still verifies the signed `InRelease` metadata.

The apt packages are installed in two layers (base tools, then network tools).
Installing the full set in one BuildKit layer made `apt-get` grow past 6 GB
anonymous RSS and triggered a host OOM; the same set installs well under a
2 GB cap when split or run in a plain container. The Go stage sets
`GOMAXPROCS=2` and `-p=2` to limit parallel compile memory.

### Go tool build inputs

The Go tools are built from source, not from the upstream release archives. The
upstream releases pin vulnerable transitive module versions in their own
`go.mod`, so `images/web-security/gomod/` holds the patched requirement set for
each tool and is the pinned build input:

| Tool | Release | Module | Bumped requirements |
|---|---|---|---|
| ffuf | `v2.3.0` | `github.com/ffuf/ffuf/v2` | `golang.org/x/net v0.62.0`, `brotli v1.2.7` |
| gobuster | `v3.8.2` | `github.com/OJ/gobuster/v3` | `golang.org/x/net v0.62.0`, `x/crypto v0.59.0`, `x/sys v0.50.0` |
| nuclei | `v3.11.1` | `github.com/projectdiscovery/nuclei/v3` | `x/net v0.62.0`, `x/crypto v0.59.0`, `x/text v0.44.0`, `x/mod v0.42.0`, `x/sys v0.50.0`, `compress v1.20.2`, `brotli v1.2.7`, `goldmark v1.7.17`, `kin-openapi v0.149.0`, `go-git/v5 v5.19.2`, `go-jose/v4 v4.1.6`, `grpc v1.84.0` |
| httpx | `v1.12.0` | `github.com/projectdiscovery/httpx` | `x/net v0.62.0`, `x/crypto v0.59.0`, `x/text v0.44.0`, `x/sys v0.50.0`, `compress v1.20.2`, `brotli v1.2.7`, `goldmark v1.7.17` |
| subfinder | `v2.17.0` | `github.com/projectdiscovery/subfinder/v2` | `x/net v0.62.0`, `x/crypto v0.59.0`, `x/text v0.44.0`, `x/sys v0.50.0`, `compress v1.20.2`, `brotli v1.2.7`, `goldmark v1.7.17` |
| katana | `v1.8.0` | `github.com/projectdiscovery/katana` | `x/net v0.62.0`, `x/crypto v0.59.0`, `x/text v0.44.0`, `x/sys v0.50.0`, `compress v1.20.2`, `brotli v1.2.7`, `goldmark v1.7.17`, `pgx/v5 v5.9.0` |
| dalfox | `v2.13.0` | `github.com/hahwul/dalfox/v2` | `x/net v0.62.0`, `x/crypto v0.59.0`, `x/text v0.44.0`, `x/mod v0.42.0`, `x/sys v0.50.0`, `echo/v4 v4.16.1` |

The source comes from the Go module proxy, which is immutable and verified
against the Go checksum database. The build copies the committed requirement
files over the upstream ones and then asserts the module metadata of the
resulting binary: every fixed version must be present, and the vulnerable
version must be absent. The build fails rather than shipping a binary that
does not satisfy the assertion.

`go mod tidy` must never run in the image build. The tools do not import the
bumped modules directly, so tidy drops the upgrades and silently restores the
vulnerable versions.

### Module metadata checks

The checks live in `images/web-security/check-modules.sh`, driven by two
committed lists, so they can be exercised without a Docker build:

- `module-requirements.txt` — `<tool> <module> <version>` triples that the
  named tool must embed;
- `forbidden-modules.txt` — `<module> <version>` pairs that no binary in the
  image may embed.

Each list is read line by line and split on whitespace, so a module path
stays paired with its own version. `tests/unit/test_image_module_assertions.py`
covers the passing case and the failing ones: a deliberately injected
forbidden module version, a forbidden entry that is not the first one, a
missing required version, missing metadata, and a requirement file that was
rewritten. The Dockerfile runs the same script, so the tested behaviour is the
shipped behaviour.

### Dependency file immutability

The build resolves modules with `-mod=readonly`, which refuses to change the
requirement files. It also compares `go.mod` and `go.sum` against the
committed copies after the build with `check-modules.sh compare`, and fails if
either changed. A pinned requirement therefore cannot be silently rewritten by
the build, and the comparison is covered by the same unit tests as the rest
of the checker.

## Trusted VPN gateway image (experimental, scan red)

An eighth image definition, `vpn-gateway`, has been added as a **trusted
infrastructure image**. It is separate from the six catalog pentest variants
and from the experimental `gui` image. Its reference is
`haibox/vpn-gateway:0.1.0`: a minimal Debian trixie slim base with OpenVPN,
WireGuard tools, iproute2, wget, and ca-certificates. It is intended to own a
tunnel in a dedicated container with `NET_ADMIN` and `/dev/net/tun`; no runner
receives those, and the VPN configuration is a read-only host-only bind mount
into the gateway, never into an engagement runner.

**Gate decision: built, verified, scan failed.** On 2026-11-29 the image built
against real Docker with digest
`sha256:4bf21b5c549b9a538b689052426af7b8f07a0d00552bc1ef5f7ec79902c7e0e3`.
`image verify` passed as uid/gid 65534 for openvpn, wg, ip, and wget. Trivy
reported 114 HIGH and 0 CRITICAL findings across 33 advisory IDs and 27
packages, including openvpn, openssl, util-linux, wget, and Perl base, with no
fix in the pinned snapshot; the scan gate stayed red with no suppressions. There
is no production claim for this image, and runner routing, DNS handling, and the
kill switch remain unimplemented. See [ADR-0018](adr/0018-verified-vpn-gate.md). The six catalog
images remain scan-unclean; `gui` is still the only image with a green scan.

## Build and verify

```bash
uv run haibox image build web-security
uv run haibox image verify web-security
```

`image verify` runs each manifest `verify` command in a restricted ephemeral
container: read-only root filesystem, `--cap-drop ALL`, no network, non-root
user. A missing tool or a version mismatch fails the command.

The Go tools get an additional functional check, `scripts/smoke-web-security.sh`,
which runs inside the image and exercises every rebuilt tool against a local
HTTP server: 7 version checks, 6 functional checks, and a read-back of the
embedded module metadata from the shipped binaries. It needs no external
network, so it works against the isolated runner profile.

```bash
scripts/smoke-web-security.sh web-security
```

## Network isolation probe

The integration test creates a real engagement container and network, then
attempts real connections:

```bash
HAIBOX_RUN_INTEGRATION=1 uv run pytest -q tests/integration/test_docker_smoke.py
```

It checks, from inside the runner:

- no default route and no global IPv6 address;
- external DNS resolution fails;
- TCP/22, TCP/5432, and TCP/5355 on the host LAN address fail;
- TCP/22 and TCP/5432 on every global IPv4 address on the Docker host fail;
- the link-local metadata address fails;
- `1.1.1.1:443`, `8.8.8.8:53`, and a public IPv6 destination fail;
- an HTTP request to a public host fails at DNS;
- the network reports `gateway_mode_ipv4=isolated`,
  `gateway_mode_ipv6=isolated`, and no IPAM gateway;
- the host has no IPv4 address on the bridge interface;
- container-to-container TCP and Docker name resolution on the engagement
  network still work.

The last item is the authorized lab-target path. The test does not claim scope
enforcement: a tool can still contact any target on the engagement bridge.

## Scan and suppression verification

```bash
uv run haibox image scan web-security
```

`haibox image scan` runs Trivy with `--severity HIGH,CRITICAL` and the
image-local `images/<name>/trivyignore.yaml`. It exits non-zero on any remaining
finding.

A scan also has to prove it covered the image's OS packages. Trivy reports
Fedora as unsupported and does not detect Arch Linux as an OS; both cases still
exit `0`. HAIBOX parses the report instead of trusting the exit code:

- Trivy coverage requires a complete OS identity and an `os-pkgs` result with a
  package-manager type and a non-empty package inventory (`--list-all-pkgs`). An
  empty report is not accepted as proof that the image is package-free.
- When Trivy is not covered and Grype is installed, the scan falls back to
  Grype. Trivy findings and operational errors survive the fallback and cannot be
  cleared by a clean Grype report.
- Grype coverage requires a `matches` list, an image source target with identity,
  layers, and content size, an identified distro name and version, a valid
  vulnerability database with no reported error, and structurally complete
  matches.
- Exit codes must agree with the report: Trivy accepts `0`/`1`, Grype accepts
  `0`/`2`. A code that contradicts the findings, or any unexpected code, fails
  the scan even when it was previously treated as success.
- An empty, unparseable, uncovered, or contradictory report fails the scan; it is
  never a pass.

### Scanner coverage validation (2026-11-11)

Run against a real Docker endpoint with Trivy 0.76.2 and Grype 0.121.3:

| Image | Trivy | Fallback | Result |
|---|---|---|---|
| `haibox/core:0.1.0` (Debian 13.7) | Covered | Not used | 138 HIGH/CRITICAL; gate red |
| `fedora:44` | `Unsupported os` | Grype `fedora 44` | 16 HIGH, 8 Medium; gate red on 16 HIGH |
| `archlinux:latest` | OS not detected | Grype `archlinux 20261108.0.623074` | Grype 2 High; Trivy still reported 24 HIGH/CRITICAL non-OS findings; gate red on 26 combined |

Rerunning the adapter after the fail-closed validation change reproduced the
same results, so the stricter checks did not hide or invent findings. Unit
regressions additionally reject an OS-only Trivy report, an empty or malformed
package inventory, a Grype report without target/database evidence, a malformed
match, and exit codes that contradict the parsed findings.

### GUI image scan (2026-11-12)

The GUI image is a Fedora image, so Trivy reports `Unsupported os` and the
Grype fallback covers the OS.

| Image | Trivy | Fallback | Result |
|---|---|---|---|
| `haibox/gui:0.1.0` (Fedora 46) | `Unsupported os` | Grype `fedora 46` | 0 HIGH/CRITICAL; gate green |

The previous Fedora 44 GUI fixture reported 66 HIGH/CRITICAL findings (50 in
Pillow, 16 in PCRE2). Every one of them is fixed upstream, and the rebuilt
image carries the fixed packages (`python3-pillow` 13.0.0, `pcre2` 10.49), so
no ignore file, no `--ignore-unfixed`, and no exception was needed. The
remediation and the rejected alternatives are recorded in
`docs/superpowers/poc/2026-11-12-gui-image-security.md`.

The image is still **experimental**: Fedora 46 is a pre-release snapshot at the
time of the scan, so the image must be rebuilt on the stable release before it
can be called production-qualifiable.

The Fedora and Arch runs confirm that the fallback covers the OS and that the
gate fails on real findings instead of passing on an empty Trivy report. Trivy
still scans language packages when it cannot scan OS packages, so the fallback
keeps those findings; the combined count can overlap but never clears a finding.
These base-image findings are not suppressed; they are the current blocker for
a Fedora or Arch desktop image.

Findings that cannot be fixed with the current upstream inputs are analysed
individually in
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md). They
are not added to the ignorefile; the gate stays red until a newer Debian
snapshot or upstream tool release removes them.

To verify the suppressions against raw and filtered output:

```bash
scripts/verify-trivy-suppressions.sh haibox/web-security:0.1.0
```

Set `TRIVY_BIN` if `trivy` is not on `PATH`.

The script scans twice (raw and with `--ignorefile`), then fails unless all of
the following hold:

- HIGH/CRITICAL vulnerability findings are identical in both reports;
- no secret findings remain in the filtered report;
- every removed secret finding matches a rule ID and path declared in the
  ignorefile.

A negative test copies a fixture key to a non-fixture path; that copy must
still be reported, proving the suppression is path-scoped and not rule-wide.
The script itself is checked against synthetic reports: a suppressed fixture
path passes, a non-fixture path fails, and a changed vulnerability set fails.

## Results

### 2026-11-13 Web Security Go-tool rebuild

The upstream Go releases pin the vulnerable transitive module versions in their
own `go.mod`, so a tool version bump cannot remove the findings. This rebuild
compiles every Go tool from its pinned upstream release with the affected
modules replaced by their fixed versions, using the committed requirement sets
described in [Go tool build inputs](#go-tool-build-inputs).

| Check | Result |
|---|---|
| Build | Passed; `haibox/web-security:0.1.0` |
| Image ID / manifest-list digest | `sha256:6bb9ed2617f538392d327fafba62f49b4bbc54dbd961bf33c842980acded9314` |
| Build assertions | Passed; 40 required module versions and 29 forbidden versions, checked by `check-modules.sh` |
| Dependency file immutability | Passed; the build resolves modules with `-mod=readonly` and compares `go.mod`/`go.sum` against the committed copies after each tool, so no pinned requirement changed |
| `image verify` | Passed; all 15 pinned tools run successfully in a restricted non-root container |
| In-image smoke test | Passed; 7 version checks, 6 functional checks against a local target, and 40 module-version read-backs from the shipped binaries |
| Trivy HIGH/CRITICAL, baseline image | 227 findings: 3 CRITICAL, 224 HIGH |
| Trivy HIGH/CRITICAL, rebuilt image | 147 findings: 0 CRITICAL, 147 HIGH |
| Trivy HIGH/CRITICAL, previous remediated build | 147 findings: 0 CRITICAL, 147 HIGH |
| Grype HIGH/CRITICAL, baseline image | 271 (39 CRITICAL, 232 HIGH) of 675 matches |
| Grype HIGH/CRITICAL, rebuilt image | 218 (28 CRITICAL, 190 HIGH) of 590 matches |
| Grype HIGH/CRITICAL, previous remediated build | 218 (28 CRITICAL, 190 HIGH) of 590 matches |
| Go binaries with a Trivy finding | 7 of 7 before, 0 of 7 after |
| Grype advisories removed | 46 distinct advisories removed, 0 added |
| Grype advisories against the previous remediated build | 0 removed, 0 added |
| `haibox image scan` | Exit 1; 147 HIGH/CRITICAL remain, so the gate stays red |

The comparison is a like-for-like one: the previous image was preserved as
`haibox/web-security:0.1.0-baseline-p0` (`2543840d4ade`) and both images were
scanned back to back with the same scanner database, so the difference is the
image and not the advisory feed.

Two deltas are recorded, because they answer different questions. Against the
original image the rebuild removes 80 findings. Against the previous remediated
build — the same seven tools with the same fixed versions, compiled by the
earlier build recipe — the result is identical: Trivy 147 (0 CRITICAL) in both
and Grype 590 matches (28 CRITICAL) in both, with 0 advisories removed and 0
added. The build-mechanism corrections therefore introduce no new finding.

Trivy findings per target:

| Target | Baseline | Rebuilt |
|---|---:|---:|
| Debian 13.7 packages | 145 | 145 |
| `usr/local/bin/dalfox` | 26 | 0 |
| `usr/local/bin/gobuster` | 18 | 0 |
| `usr/local/bin/nuclei` | 15 | 0 |
| `usr/local/bin/ffuf` | 10 | 0 |
| `usr/local/bin/katana` | 5 | 0 |
| `usr/local/bin/httpx` | 3 | 0 |
| `usr/local/bin/subfinder` | 3 | 0 |
| `dirsearch` `native/Cargo.lock` | 2 | 2 |
| **Total** | **227** | **147** |

The Debian layer is unchanged, so the 145 remaining OS findings are the same
dependency debt as before; every finding that the rebuild could remove is
gone. The three CRITICAL findings were removed, not suppressed:
`CVE-2026-118264` (`github.com/labstack/echo/v4` in `dalfox`),
`CVE-2026-33815` and `CVE-2026-33816` (`github.com/jackc/pgx/v5` in `katana`),
plus `CVE-2026-84304` and `CVE-2026-84445` (`google.golang.org/grpc` in
`nuclei`) and 75 further HIGH findings disappear from the raw report because
the rebuilt binaries no longer contain the affected module versions.

Grype confirms the same direction from its own database: 675 → 590 matches,
271 → 218 HIGH/CRITICAL, and the OS layer is identical in both runs (579
matches). The two scanners do not agree on the severity of every finding, so
the counts are not comparable to each other; only each scanner's own
before/after pair is. Three advisories remain in the rebuilt binaries and have
no fix available: `github.com/labstack/echo/v4` (the fix ships only on the
`v5` module path), the deprecated `golang.org/x/crypto/openpgp` package, and
the Go standard library `go1.26.10` (fixed in `go1.26.11`). They are analysed
in [`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md).

`osint` and `full` are built `FROM haibox/web-security:0.1.0`, so they inherit
the rebuilt tools. At the time of this section their recorded scan baselines
predated the rebuild and were stale for the Go modules; they were rebuilt with
it on 2026-11-17, and the 2026-11-17 matrix further down this document is
the current one.

### 2026-11-08 rebuild (Debian 13 trixie, snapshot 20261108)

| Check | Result |
|---|---|
| Build | Passed; `haibox/web-security:0.1.0` |
| Image ID / manifest-list digest | `sha256:5dfddb51e8dbfb716c8a9d341434f9da9b2c099a4873440d01e39c96f520b9aa` |
| `image verify` | Passed; all 15 pinned tools run successfully in a restricted non-root container |
| Integration: container shape | **PASSED** |
| Integration: network isolation | **PASSED** |
| Trivy HIGH/CRITICAL | **FAILED (open)** — 165 findings: 3 CRITICAL, 162 HIGH; 83 OS-package, 82 Go/Cargo-module |
| Suppressed findings | 25 secret findings removed, 0 remaining; 0 vulnerability findings removed |
| Suppression scope check | **PASSED** — all removed secrets matched a declared rule and fixture path; a copied key at `/real/leaked.key` was still reported |
| Network isolation probe | **PASSED** for the `isolated` profile; the legacy `internal` profile was removed (ADR-0009) |

The image was rebuilt while resolving the OSINT dependency. The digest above is
the current local artifact. A fresh raw/filtered scan confirmed the same 165
findings (3 CRITICAL, 162 HIGH), with 25 secret findings removed by the scoped
ignore file. Future dependent builds should use `--reuse-dependencies` when the
scanned Web Security tag is already present, so the evidence digest does not
change.

This rebuild moved from snapshot `20261101T000000Z` to `20261108T000000Z`,
which provides `ruby3.3 3.3.13-0+deb13u1` and removes 24 findings. It also:

- removed `dnsutils`/`bind9-dnsutils`, which pulled `liblmdb0` and `libxml2`
  (13 findings, including 4 CRITICAL, with no fixed Debian version);
- removed `wget`, which duplicated `curl` and carried 2 findings;
- upgraded `dalfox` from `v2.9.2` to `v2.13.0`;
- pinned `cryptography==50.0.0` and `pyopenssl==26.4.0` in the `dirsearch`
  virtual environment;
- purged `pipx` and `python3-venv` after the Python tool installs.

`dig` is no longer bundled. Use `getent hosts`, `nslookup` from a tool that
ships its own resolver, or a dedicated network image when DNS tooling is needed.

Vulnerability concentration (filtered report):

- OS packages (83): `libpython3.13-minimal`/`libpython3.13-stdlib`/`python3.13`
  (20 combined), the `util-linux` family (`bsdutils`, `libblkid1`, `libmount1`,
  `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux`), `libexpat1`,
  `libsqlite3-0`, `curl`/`libcurl`, and `libpcap0.8t64`;
- Go/Cargo modules (82): `golang.org/x/net` (31), `golang.org/x/crypto` (22),
  `github.com/labstack/echo/v4` (6), `github.com/getkin/kin-openapi` (5),
  `golang.org/x/mod`, `golang.org/x/text`, `github.com/klauspost/compress`,
  `github.com/jackc/pgx/v5` (2 CRITICAL), and build metadata in the
  `dirsearch` `Cargo.lock` (`pyo3`, `quinn-proto`).

The three remaining CRITICAL findings are:

- `CVE-2026-118264` in `github.com/labstack/echo/v4` inside `dalfox`
  (installed `v4.15.2`, fixed `4.16.1`);
- `CVE-2026-33815` and `CVE-2026-33816` in `github.com/jackc/pgx/v5` inside
  `katana` (installed `v5.7.2`, fixed `5.9.0`).

These are embedded in the latest upstream releases and are not fixed by a tool
version bump. They are analysed in
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md) and are
not suppressed. The scan gate therefore remains red. Remediation requires a
newer Debian snapshot or package set (for the OS findings) and upstream Go
module upgrades (for the embedded-module findings). `docs/roadmap.md` records
this as the remaining M1 blocker.

### 2026-11-17 rebuild (unfixable-package removal)

| Check | Result |
|---|---|
| Build | Passed; `core`, `network-security`, `web-security`, `ad-security`, `osint`, `full` |
| `image verify` | Passed for all six images (18 / 12 / 15 / 5 / 6 / 31 tools as uid/gid 65534) |
| Trivy HIGH/CRITICAL | **FAILED (open)** — 0 CRITICAL in every image; the HIGH residue is Debian dependency debt, and none of the remaining advisories has a fix in the pinned trixie-security snapshot |
| Trivy language-package findings (HIGH/CRITICAL) | 0 in every image (Go binaries and the `dirsearch` Rust tree) |
| Suppressed findings | 25 secret findings removed in each of the three images that carry a scoped ignore file (Web Security, OSINT, Full); **0 vulnerability findings removed** |

This rebuild removes the last Trivy CRITICAL findings from the catalog. Trivy
reports no CRITICAL finding in any of the six images; Grype's severity
mapping rates the same Debian OS advisories Critical (28 matches per image),
which is a difference in the databases' severity mapping over one OS
population, not new exposure. Two Debian packages carried every Trivy
CRITICAL finding that came from the Debian base; the three CRITICAL findings
in the Go binaries were separate and went with the 2026-11-13 Go-tool
rebuild:

- `liblmdb0` (CVE-2019-16224, CVE-2019-16225, CVE-2019-16227 CRITICAL, plus
  CVE-2019-16226 and CVE-2019-16228 HIGH) was pulled by
  `knot-dnsutils` through `libknot15`, and by `samba-common-bin` and
  `smbclient` alike through `samba-libs` → `libldb2`. The Debian security tracker lists the five 2019
  LMDB advisories as `open` for trixie **and** for sid and forky: upstream
  LMDB has not shipped a fix, so no snapshot can remove them.
- `libxml2` (CVE-2026-6653 CRITICAL, plus CVE-2026-74860, CVE-2026-86138,
  CVE-2026-86139, CVE-2026-86140, CVE-2026-86142, CVE-2026-86143, and
  CVE-2026-86144 as HIGH) was pulled by `smbclient` through
  `libarchive13t64`. No fix exists in trixie; the tracker lists one in sid and
  forky for each of them (`2.14.5+dfsg-0.1` for CVE-2026-6653,
  `2.15.3+dfsg-1` for CVE-2026-74860, and `2.15.4+dfsg-1` for the other
  six).

The chains were removed instead of the findings being suppressed:

- `network-security` and `full` replace `knot-dnsutils` with `ldnsutils`
  (`drill`, `ldns-read-zone`, `ldns-walk`). `ldnsutils` depends only on
  `libc6`, `libldns3t64`, `libpcap0.8t64`, and `libssl3t64`, so it pulls
  neither `liblmdb0` nor `libxml2`. `bind9-dnsutils` is not a substitute:
  `bind9-libs` pulls both.
- `ad-security` and `full` drop `samba-common-bin` and `smbclient`. SMB
  assessment is covered by Impacket, which the images already install
  (`smbclient.py`, `net.py`). `samba-common-bin` also brought
  `libcups2t64` (2 HIGH) and `libncurses6` (1 HIGH), which it depends on
  directly.
- `web-security` drops the vendored `dirsearch` native Rust tree. The optional
  native engine needs CPython 3.14 (the image ships 3.13) and a Rust
  toolchain (not installed), so it can never be built or loaded here. The
  tree only contributed a `Cargo.lock` pinning `pyo3` 0.24.1
  (GHSA-36hh-v3qg-5jq4) and `quinn-proto` 0.11.14 (GHSA-4w2j-m93h-cj5j);
  the Python code path loads the compiled module, not these sources, and
  `dirsearch --help` still passes in the rebuilt image.

Scanned back to back with the same Trivy database, the 2026-11-09 artifacts
and the 2026-11-17 rebuild compare as follows.

| Image | 2026-11-09 artifact | 2026-11-17 rebuild | Change |
|---|---|---|---|
| `core` | 144 HIGH, 0 CRITICAL | 144 HIGH, 0 CRITICAL | unchanged |
| `network-security` | 146 HIGH, 3 CRITICAL | 146 HIGH, 0 CRITICAL | −5 `liblmdb0`, +2 `ldnsutils`/`libldns3t64` |
| `web-security` | 224 HIGH, 3 CRITICAL | 145 HIGH, 0 CRITICAL | −80 Go findings in the compiled binaries (2026-11-13 rebuild), −2 `pyo3`/`quinn-proto` |
| `ad-security` | 226 HIGH, 4 CRITICAL | 214 HIGH, 0 CRITICAL | −5 `liblmdb0`, −8 `libxml2`, −3 `libcups2t64`/`libncurses6` |
| `osint` | 224 HIGH, 3 CRITICAL | 145 HIGH, 0 CRITICAL | −80 Go findings in the compiled binaries (inherited from the 2026-11-13 `web-security` rebuild, shipped in its 2026-11-17 rebuild), −2 `pyo3`/`quinn-proto` |
| `full` | 306 HIGH, 7 CRITICAL | 217 HIGH, 0 CRITICAL | −80 Go findings in the compiled binaries (inherited from the 2026-11-13 `web-security` rebuild, shipped in the 2026-11-17 rebuild), −5 `liblmdb0`, −8 `libxml2`, −3 `libcups2t64`/`libncurses6`, −2 `pyo3`/`quinn-proto`, +2 `ldnsutils`/`libldns3t64` |

The counts of the older artifacts differ from the numbers recorded in the
2026-11-09 matrix because the Debian advisory feed grew after that scan; both
columns above are Trivy runs of the same scanner database on the same day, so
the difference between them is the image and not the feed.

The gate remains red. Every remaining HIGH finding is a Debian OS package
whose advisory is still `open` in the trixie-security snapshot the catalog
pins. Per image, 41–43 distinct advisories remain: 24 or 25 of them have a fix
in sid or forky only — releases the catalog does not build from — and the
remaining 17 or 18 have no applicable fix. The 2026-11-17
snapshot carries the same versions as 2026-11-08 for all 44 packages
implicated in the remaining findings (checked in both trixie main and
trixie-security), so a newer triage snapshot removes none of them either. The base layer is the bulk of the residue: the
`debian:13-slim` digest carried 49 HIGH findings in the 2026-11-09 scan, of
which only `apt` CVE-2026-109518 and `zlib` CVE-2026-85091 had a fix inside
trixie, and the images' own package upgrade already carried both fixes.

The scan gate was not made green by suppression, by `--ignore-unfixed`, or by
a global ignore; it stays red until upstream ships the fixes or the base
image changes. The residue and its reachability are analysed in
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md).

Two upstream fixes that exist but were not applied are recorded as follow-ups
rather than silent omissions. Their severities differ, and none of the three
counts towards the HIGH/CRITICAL gate: the `pgx/v5` advisory is **Low** in
Trivy, the `otel/trace` advisory is **Medium** in Trivy and in Grype, and the
Go standard-library advisory is **Unknown** in Trivy in the 2026-11-17
database (**Medium** in the 2026-11-18 one) and **Medium** in Grype.
`pgx/v5` can move from 5.9.0 to 5.9.2 and `otel/trace` from 1.44.0 to 1.47.0,
and the Go builder can move from `golang:1.26` to
`golang:1.26.11-bookworm` (`sha256:79ecd0a7157c7a4cf3b281ced8465350591bf54fedab540e75374a003e1fde7e`)
to clear the `go1.26.10` standard-library advisory. None blocks the gate, and
all three need a Go rebuild of the seven pinned tools.

### Catalog scan and verification matrix (2026-11-17)

| Check | Core | Network Security | Web Security | AD Security | OSINT | Full |
|---|---|---|---|---|---|---|
| Build | Passed 2026-11-17 | Passed 2026-11-17 | Passed 2026-11-17 | Passed 2026-11-17 | Passed 2026-11-17 | Passed 2026-11-17 |
| Manifest-list digest | `sha256:1809fa72…8547f2` | `sha256:c7d13703…e15dc` | `sha256:8995f15d…83d789` | `sha256:f92caeb7…7dc024` | `sha256:1204be1d…b33356` | `sha256:50da3d8a…3677ac` |
| `image verify` | Passed (18 tools) | Passed (12 tools) | Passed (15 tools) | Passed (5 tools) | Passed (6 tools) | Passed (31 tools) |
| Trivy HIGH/CRITICAL | 144 (144 HIGH, 0 CRIT) | 146 (146 HIGH, 0 CRIT) | 145 (145 HIGH, 0 CRIT) | 214 (214 HIGH, 0 CRIT) | 145 (145 HIGH, 0 CRIT) | 217 (217 HIGH, 0 CRIT) |
| Debian OS findings | 144 (144 HIGH, 0 CRIT) | 146 (146 HIGH, 0 CRIT) | 145 (145 HIGH, 0 CRIT) | 214 (214 HIGH, 0 CRIT) | 145 (145 HIGH, 0 CRIT) | 217 (217 HIGH, 0 CRIT) |
| Language module findings (HIGH/CRITICAL) | 0 | 0 | 0 | 0 | 0 | 0 |
| Scoped secret suppressions | 0 | 0 | 25 removed (0 remaining) | 0 | 25 removed (0 remaining) | 25 removed (0 remaining) |
| Gate status | Failed (Debian debt) | Failed (Debian debt) | Failed (Debian debt) | Failed (Debian debt) | Failed (Debian debt) | Failed (Debian debt) |

Trivy reports no CRITICAL finding in any catalog image any more, and Trivy
reports no language-package finding at HIGH/CRITICAL in any image. Grype's
severity mapping rates the same Debian advisory set Critical (28 matches per
image: the eight `libcurl` advisories across three packages and CVE-2026-19445
across the four `python3.13` packages), so the difference is the databases'
severity mapping over the same Debian base, not new exposure. Every remaining HIGH
finding is a Debian OS package whose advisory is open in the trixie-security
snapshot the catalog pins, so every gate status stays open on dependency debt
alone.

The previous matrix (2026-11-09) is kept below for history.

### Catalog scan and verification matrix (2026-11-09)

| Check | Core | Network Security | Web Security | AD Security | OSINT | Full |
|---|---|---|---|---|---|---|
| Build | Passed | Passed | Passed | Passed | Passed | Passed |
| Manifest-list digest | `sha256:962ce703…d68c5fc` | `sha256:75a634b4…effcd3` | `sha256:5dfddb51…520b9aa` | `sha256:8cef90b5…effaf3d9` | `sha256:baf53815…c000d3c5` | `sha256:bfac7833…be69dd2b` |
| `image verify` | Passed (18 tools) | Passed (12 tools) | Passed (15 tools) | Passed (5 tools) | Passed (6 tools) | Passed (31 tools) |
| Trivy HIGH/CRITICAL | 82 (82 HIGH, 0 CRIT) | 87 (84 HIGH, 3 CRIT) | 165 (162 HIGH, 3 CRIT) | 98 (94 HIGH, 4 CRIT) | 165 (162 HIGH, 3 CRIT) | 181 (174 HIGH, 7 CRIT) |
| Debian OS findings | 82 (82 HIGH, 0 CRIT) | 87 (84 HIGH, 3 CRIT) | 83 (83 HIGH, 0 CRIT) | 98 (94 HIGH, 4 CRIT) | 83 (83 HIGH, 0 CRIT) | 99 (95 HIGH, 4 CRIT) |
| Language module findings | 0 | 0 | 82 (79 HIGH, 3 CRIT) | 0 | 82 (79 HIGH, 3 CRIT) | 82 (79 HIGH, 3 CRIT) |
| Scoped secret suppressions | 0 | 0 | 25 removed (0 remaining) | 0 | 25 removed (0 remaining) | 25 removed (0 remaining) |
| Gate status | Open (Debian debt) | Open (liblmdb0) | Open (Go modules) | Open (liblmdb0, libxml2) | Open (Go modules) | Open (combined) |

This is the matrix as it stood on 2026-11-09, before the 2026-11-13 Web
Security Go-tool rebuild and the 2026-11-17 rebuild. The Web Security column
was superseded by the [2026-11-13 Go-tool rebuild](#2026-11-13-web-security-go-tool-rebuild):
147 HIGH, 0 CRITICAL, and the two HIGH `dirsearch` Cargo findings
(`pyo3`, `quinn-proto`) that the 2026-11-17 rebuild removed with the native
Rust tree. The other five columns were unaffected by that rebuild. The matrix
above is the history; the current results are in the
[2026-11-17 matrix](#catalog-scan-and-verification-matrix-2026-11-17).

All six images use the same Debian snapshot (`20261108T000000Z`) and base digest as Web Security.
Core installs only shell, file, and network triage packages. Network Security
adds capture, DNS, discovery, and service-triage packages on top of Core.
AD Security adds Kerberos, LDAP, SMB, and Impacket on top of Core. OSINT adds
DNS, public-source, and metadata tools on top of Web Security. Full is the union
of all toolsets. None of the images adds a default route, a host gateway, a
published port, or a capability to the container specification; capabilities come
from the engagement profile.

All six images build, verify, and now have recorded Trivy scan baselines.
Scoped `trivyignore.yaml` files are present for Web Security, OSINT, and Full,
each suppressing only the 25 upstream test fixtures in nuclei-templates.
Findings across all variants are tracked in
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md).

### Prior bookworm image (historical)

The previous Debian 12 image was built and scanned but is not the current
artifact. It reported **232 HIGH/CRITICAL** vulnerability findings (22
CRITICAL) plus 25 secret findings under `/opt/nuclei-templates`. The scoped
suppression file removed all 25 secret findings and no vulnerability findings.
Those package and Go-module findings are why the base moved to Debian 13.
The 2026-11-13 Go-tool rebuild removed the 80 Go findings from
`web-security`, its three CRITICAL ones among them; the 2026-11-17 rebuild
propagated the rebuilt tools to `osint` and `full` and removed the Debian
CRITICAL findings (`liblmdb0`, `libxml2`) and the two HIGH Cargo findings.
The catalog has no Trivy CRITICAL finding and no language-package finding at
HIGH/CRITICAL left; the MEDIUM, LOW, and UNKNOWN Go findings remain and do
not count towards the gate. The scan is
still not green on the Debian HIGH residue described above.
