<p align="center">
  <img src="assets/haibox-banner.svg" alt="HAIBOX - Your pentest lab. In a box." width="100%">
</p>

<h1 align="center">HAIBOX</h1>

<p align="center">
  A Docker-based pentesting workstation. Manual-first. Built for your lab.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#choose-your-toolkit">Toolkits</a> &middot;
  <a href="#everyday-commands">Commands</a> &middot;
  <a href="#security-and-current-limits">Security</a> &middot;
  <a href="docs/user-guide.md">Documentation</a>
</p>

**HAIBOX puts your security tools, workspaces, and testing sessions in one place.**
Choose a Docker image, create an engagement, and open your terminal. An
*engagement* is a separate testing project with its own scope, container,
network, and persistent workspace.

HAIBOX has its own CLI and image definitions. It runs directly with Docker on
Linux; a VM is optional, not a requirement.

> [!IMPORTANT]
> **Alpha software.** The default runner network has no external connectivity.
> VPN traffic routing, a VPN kill switch, and AI integration are not available
> yet. GUI forwarding is not implemented; an internal Xpra proof of concept is
> not a supported command or feature. Current image scans contain unresolved
> HIGH findings (Trivy reports no CRITICAL finding in any catalog image; Grype's
> severity mapping rates the same Debian advisories Critical). See the
> [current limits](#security-and-current-limits)
> before running target-facing work.

## What you get

- **Choose your tools:** Core, Web, Network, Active Directory, OSINT, or Full images.
- **Keep work organized:** separate engagements and persistent workspaces, with
  an interactive menu, shell access, and one-off commands.
- **Keep a record:** host-side evidence, SHA-256 manifests, and hash-chained audit
  logs, plus image build, verification, and scanning commands.

## Quick start

### 1. Install HAIBOX

```bash
curl -fsSL https://0xssfl.github.io/haibox/install.sh | bash
```

The installer bootstraps `uv`, verifies the release checksum, and installs the
`haibox` command with `uv tool install`. You need **Linux, Docker Engine 28+,
and Git**. Image builds need internet access.

To work from source instead:

```bash
git clone https://github.com/0xSSfL/haibox.git
cd haibox
uv sync --locked --extra dev
```

Review the [host Docker notes](docs/host-docker-review.md) before running your
first workload. Access to a rootful Docker daemon is highly privileged.

### 2. Set up Docker and HAIBOX

For a local rootful Docker installation, create this client-side context once:

```bash
docker context create haibox --docker "host=unix:///var/run/docker.sock"
haibox init
haibox doctor
```

If you installed from source, prefix commands with `uv run` (for example,
`uv run haibox init`).

Already have a `haibox` context? Inspect its endpoint with
`docker context inspect haibox` instead of recreating it. **A named context does
not create a separate Docker daemon or isolate your host.** For a different
endpoint, follow the [user guide](docs/user-guide.md).

### 3. Build a toolkit

Start with the Web Security image:

```bash
uv run haibox image build web-security
uv run haibox image verify web-security
```

Verification checks that the tools execute; it does **not** mean the image is
free of vulnerabilities. With Trivy or Grype installed, review its scan:

```bash
uv run haibox image scan web-security
```

The scan exits non-zero when HIGH/CRITICAL findings remain, the scanner fails,
or the scanner cannot prove it scanned the image OS packages. Trivy runs first
with `--list-all-pkgs`; coverage requires an `os-pkgs` result with a package
manager and a non-empty package inventory. When Trivy cannot cover the image
(Fedora, Arch Linux), HAIBOX falls back to Grype and requires an image target
inventory, distro identity, a valid vulnerability database, and structurally
complete matches. Exit codes that contradict the report also fail the scan, and
an empty or unsupported report is never treated as a clean pass. Do not treat a
failed scan as a security approval. Current results are recorded in the
[image catalog](docs/image-catalog.md).

### 4. Try an offline session

This demo checks your setup without scanning a target. Its empty scope denies
all targets in the scope matcher; it is not a replacement for network controls.

```bash
uv run haibox engagement init demo \
  --name "Offline demo" \
  --profile web-security \
  --allow-empty-scope

uv run haibox preflight
uv run haibox run -- nmap --version
uv run haibox shell
```

Inside the container, save your files under **`/workspace`**. Type `exit` to
return to your host, then stop the runner when you are done:

```bash
uv run haibox container stop
```

Your workspace remains available when you reopen the session. To set up an
actual lab engagement, use the [user guide](docs/user-guide.md) and define only
targets you are authorized to test. Adding a target to scope does not make it
reachable: the default runner can communicate with containers on its own
engagement network, not external websites, your LAN, or host services.

## Choose your toolkit

| Image / profile | Intended use | Status |
|---|---|---|
| `core` | Shell, file utilities, and basic network triage | Active |
| `web-security` | Web assessment with tools such as Nmap, Nuclei, ffuf, and sqlmap | Active |
| `network-security` | Network discovery, DNS, and packet inspection | Active |
| `ad-security` | Authorized Active Directory assessment | Experimental |
| `osint` | Public-source, DNS, and metadata tooling | Experimental |
| `full` | Combined Web, Network, AD, and OSINT toolkit | Experimental |

All six have recorded build and tool-verification results. **Active does not
mean vulnerability-free**, and image selection does not change the isolated
network default. See the [image catalog](docs/image-catalog.md) for tool lists,
image dependencies, versions, and scan results.

```bash
uv run haibox image list
uv run haibox image build core
```

## Everyday commands

Run these from the cloned repository. Commands without an engagement ID use
the current engagement.

| Task | Command |
|---|---|
| Open the interactive menu | `uv run haibox tui` |
| Show your environment | `uv run haibox info` |
| List your engagements | `uv run haibox engagement list` |
| Select an engagement | `uv run haibox engagement use demo` |
| Check it is ready to run | `uv run haibox preflight` |
| Start it and open a shell | `uv run haibox up` |
| Open its shell | `uv run haibox shell` |
| Run one command | `uv run haibox run --action-class enumerate -- nmap --version` |
| Record a session transcript | `uv run haibox shell --transcript` |
| Show its scope | `uv run haibox scope show` |
| Check the scope binding | `uv run haibox scope binding` |
| Review executed commands | `uv run haibox audit commands` |
| Record a finding | `uv run haibox report finding add "Title" --severity high` |
| Measure disk use | `uv run haibox engagement usage` |
| Stop its container | `uv run haibox container stop` |
| Check stored evidence | `uv run haibox evidence verify` |
| Back the engagement up | `uv run haibox engagement export -o /media/backup/demo.tar.gz` |
| Restore it on another host | `uv run haibox engagement import /media/backup/demo.tar.gz` |
| Write a report scaffold | `uv run haibox report build` |
| Show available commands | `uv run haibox --help` |

By default, each engagement's files live under
`~/.local/share/haibox/engagements/<id>/`. Only `workspace/` is mounted writable
in the runner. Evidence, reports, secrets, and audit logs remain on the host.
Stopping a container preserves the workspace; **destroying an engagement deletes
its stored data**.

## Security and current limits

Runner defaults include a non-root user, a read-only root filesystem, restricted
mounts, and an internal network with isolated gateway mode. All capabilities
are dropped before any profile-approved additions. Runners do not receive the
Docker socket, host networking, or privileged mode.

These defaults reduce exposure; **they are not a guarantee against container
escape or a substitute for authorization**. The Docker host remains trusted.

| Area | Current limitation |
|---|---|
| Scope | The matcher checks policy; it does not enforce target/port allowlists at the network layer under the default `isolated` profile. The scope records who authorised it, under which reference, for which window, and is bound by hash to the hash-chained audit log; a drifted, unbound, or expired scope stops a runner from starting, and starting an existing `scoped` runner re-checks its policy (ADR-0013). `run` also refuses unambiguous out-of-scope target literals in argv, which is advisory and cannot see stdin, config files, a bare hostname, or a tool's own resolution. The opt-in `scoped` profile compiles the scope — addresses, exclusions and per-entry ports — into a per-engagement nftables table matching what `ScopeMatcher` decides, and parses/verifies the read-back listing before a runner starts. That policy has been loaded in a real kernel and read back inside `unshare -rn` and probed at packet level in `unshare -rmn`, but never against a real Docker endpoint, so network-enforced scope is not yet proven on a real host. See ADR-0012. |
| External targets | The default runner has no internet or external DNS access, and `scoped` removes the runner's default route as well, so a runner never reaches an external target directly. A `scoped` engagement started with `--egress-proxy` gets `HTTP(S)_PROXY` pointing at a scope-enforcing proxy container: the proxy resolves the target once, authorises every resolved address, and refuses anything the scope does not allow, including loopback, link-local, metadata, and the egress gateway. Verified against a real Docker endpoint on 2026-11-18 (authorised target answered, hostname refused until its private address was scoped, gateway/loopback/unscoped refused, and a tightened scope plus proxy restart dropped an open tunnel), but not yet with a real runner behind the proxy, so external egress is proxy-verified, not end-to-end-verified. |
| VPN | Profile storage, gateway lifecycle, and an experimental gateway image exist; the image builds and verifies but its scan gate is red (114 HIGH, 0 CRITICAL). Runner routing and the kill switch are not implemented. |
| Custom tools | `haibox custom-tools` mounts a host-only directory read-only into every runner at `/opt/haibox/custom-tools` and prepends its `bin/` to `PATH`. No setup scripts run on the host. Verified against real Docker on 2026-11-29 with `haibox/core:0.1.0`: the tool ran from the mount, which refused writes. |
| AI | The restricted Docker broker and AI adapter are not implemented. Manual use does not require AI. |
| GUI / desktop | The `haibox gui start\|attach\|stop\|status` commands exist; `start` and `attach` refuse to run while the GUI image is experimental (`status` and `stop` still work), so there is no supported native-window feature. A Fedora 44 X11 and headless-Wayland Xpra readiness prototype is documented in [verification status](docs/verification-status.md); its disposable image is not catalog material and its scan gate stays closed (Trivy rejects Fedora as unsupported, Grype reports 4 CRITICAL and 61 HIGH), Wayland input is unverified, and no other Linux distribution is supported. The separate catalog image `haibox/gui:0.1.0` (Fedora 46) is green under the Grype fallback with 0 HIGH and 0 CRITICAL, but it is experimental: the GUI commands refuse to start or attach a session while the image is experimental, and only `status` and `stop` do anything. The prototype was re-run against real Docker on 2026-11-12: fail-closed scope and network preflight, exact network-membership checks, credential rotation and removal, and a verified session replacement that refuses to touch the runtime, the credential, or the server until the previous Xpra server is confirmed terminated. |
| Image security | Unresolved Debian dependency vulnerabilities keep the scan gate open. Trivy reports no CRITICAL finding in any catalog image any more (Grype's severity mapping rates the same Debian advisory set Critical, which is a difference in severity mapping over the same Debian base), and none of the remaining HIGH findings has a fix in the trixie-security snapshot the catalog pins; 24 or 25 of the 41–43 distinct advisories in each image are fixed only in sid or forky, which the catalog does not build from, and the rest have no applicable fix. |
| Secrets and records | Secrets are plaintext at rest with file permissions. Hashes and audit chains are not tamper-proof against a trusted host user or administrator. | Every executed command is recorded in a hash-chained command log linked to the audit chain, and transcript capture is opt-in and redacted host-side, but redaction is pattern-based and can miss an unusual credential shape. Deleting evidence is audited; it is still deletion.

Use HAIBOX only on systems you own or have explicit permission to assess.
For the full trust model and limitations, read [SECURITY.md](SECURITY.md) and
the [threat model](docs/threat-model.md).

## Documentation

| Start here | What you will find |
|---|---|
| [User guide](docs/user-guide.md) | Setup, concepts, and full command reference |
| [Image catalog](docs/image-catalog.md) | Tools, profiles, image dependencies, and scan baselines |
| [Verification status](docs/verification-status.md) | The project's recorded tests and runtime checks |
| [Image validation](docs/image-validation.md) | Build, scan, and suppression-validation evidence |
| [Host Docker review](docs/host-docker-review.md) | Host impact and isolation checks |
| [Architecture](docs/architecture.md) | How the platform fits together |
| [Roadmap](docs/roadmap.md) | Current milestone and future work |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). To run the development checks:

```bash
uv sync --locked --extra dev
uv run pytest
uv run ruff check .
uv run mypy src
```

Unit tests use a fake runtime. Docker integration tests are opt-in; follow the
[integration test guide](tests/integration/README.md) before enabling them.
Report security concerns as described in [SECURITY.md](SECURITY.md).

## License

HAIBOX is [MIT licensed](LICENSE). Bundled third-party tools retain their own
licenses; see the [image licensing notes](docs/image-catalog.md#licensing-notes).

---

Built by **[0xSSfL](https://github.com/0xSSfL)**.
