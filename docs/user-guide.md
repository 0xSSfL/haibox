# HAIBOX user guide

This guide explains what HAIBOX is, how the pieces fit together, and how to use
the CLI and the interactive menu. It describes the current source tree, not a
future release. Where a capability is a placeholder, the text says so.

---

## 1. What HAIBOX is

HAIBOX is an isolation-first, manual-first penetration-testing platform. It
runs a disposable toolkit container per engagement and keeps the operator's
secrets, evidence, reports, and audit log on the host.

It is not a wrapper around another pentest distribution. The CLI, container
specification, image build system, engagement model, evidence store, audit
chain, and (future) VPN/AI adapters are independent code.

### Design rules

1. **One engagement, one container, one network.** An engagement cannot address
   another engagement's container, workspace, secrets, or evidence.
2. **The host is the trusted computing base.** Host-only data is never mounted
   into a runner.
3. **Deny by default.** Every container option is constructed by
   `ContainerSpec`; there is no pass-through of arbitrary Docker flags.
4. **The manual lane works without AI.** The AI broker, when added, is an
   optional client of the runtime, never the owner of the Docker socket.
5. **Fail closed.** An empty scope denies everything. An unknown profile, an
   unmanaged container, or a missing dedicated Docker context is an error.

### Trust boundary

```text
operator account
└── haibox CLI
    └── Docker Engine (rootful)
        ├── haibox-<engagement>       runner container
        ├── haibox-<engagement>-net   isolated bridge, no host address
        └── host-only data: secrets, evidence, reports, audit

optional: KVM VM or dedicated server around the whole block
```

Rootful Docker is root-equivalent. On a general-purpose workstation the host is
inside the trust boundary. Use the optional VM or a dedicated server for hostile
targets.

---

## 2. Requirements

- Linux with Docker Engine 28 or newer (the isolated gateway mode requires it).
- A dedicated Docker context named `haibox` (recommended), or a reviewed
  `docker.host`/`docker.context` in the configuration.
- Python 3.11+ and `uv` for development, or an installed `haibox` package.

Create the context once:

```bash
docker context create haibox --docker "host=unix:///var/run/docker.sock"
```

Do not point HAIBOX at the `default` context. The configuration rejects it by
default because sharing a daemon with unrelated workloads widens the boundary.

---

## 3. First run

```bash
uv sync --extra dev
uv run haibox init          # write ~/.config/haibox/config.yaml
uv run haibox doctor        # check directories, profiles, endpoint, daemon
uv run haibox info          # show the effective environment
```

`haibox doctor` exits non-zero if any check fails. `haibox info --json` emits
the same data as JSON for scripts.

### Quick start: one engagement

```bash
# 1. Create an engagement with a frozen profile, an explicit scope, and the
#    authorisation it rests on.
uv run haibox engagement init my-lab \
  --name "Home lab" \
  --profile web-security \
  --target 192.0.2.10 \
  --allowed-port 443 \
  --authorized-by "Jane Operator" \
  --authorization-ref "SOW-2026-17" \
  --expires 2027-01-31T00:00:00Z

# 2. One readiness gate, then start.
uv run haibox preflight
uv run haibox up            # or: haibox shell

# 3. Run a one-off command (everything after -- goes to the container).
#    The declared action class is recorded with the command.
uv run haibox run --action-class enumerate -- nmap -sV 192.0.2.10

# 4. Record what you found, then build the report.
uv run haibox report finding add "Exposed admin panel" --severity high \
  --evidence ev-... --command-id cmd-...
uv run haibox report build

# 5. Inspect, stop, and clean up.
uv run haibox container ps
uv run haibox audit verify --engagement my-lab
uv run haibox container stop
uv run haibox engagement destroy my-lab --yes
```

`preflight` exits 1 when anything is wrong, and names the failing check. An
engagement created before scope binding existed is refused at runtime until you
review it and run `haibox scope bind`.

The current engagement is stored in `~/.local/share/haibox/current`. Commands
that take an engagement id fall back to the current engagement when the argument
is omitted.

---

## 4. Core concepts

| Concept | What it means |
|---|---|
| **Engagement** | The unit of isolation. It owns a profile snapshot, scope, workspace, evidence directory, reports, secrets, and audit chain. |
| **Profile** | Declarative YAML with image, network mode, resource limits, capabilities, environment, and tool list. Six built-ins ship: `core`, `network-security`, `web-security`, `ad-security`, `osint`, `full`. The Web, Core, and Network Security images are active; the others are experimental. |
| **Scope** | Allowed targets, exclusions, allowed ports, and notes. The matcher is fail-closed: an empty scope denies everything. |
| **Runner** | The engagement container. It is created from `ContainerSpec`, not from user-supplied Docker flags. |
| **Workspace** | Per-engagement host directory mounted at `/workspace`. It is the only writable host bind. |
| **Evidence** | Host-side files with a SHA-256 manifest. Files are copied in; the runner never mounts the evidence directory. |
| **Secret** | Host-side key/value store, mode 0600, plaintext at rest. Values are never printed by the CLI. |
| **Audit** | Hash-chained JSONL. Every mutation and Docker command is appended; `audit verify` checks the chain. |
| **Image definition** | `images/<name>/Dockerfile` plus `manifest.yaml` with a pinned base digest, snapshot, tool versions, and verification commands. |
| **Custom tools** | A host-only directory at `<config_dir>/custom-tools/`. Only the tools a runner's profile may see are copied into `custom-tools/rendered/<profile>/` and mounted read-only at `/opt/haibox/custom-tools`; `bin/` is prepended to `PATH`. HAIBOX never executes these tools on the host. |

### Engagement lifecycle

```text
engagement init
  ├── validate profile (Pydantic, extra="forbid")
  ├── create <data>/engagements/<id>/
  │     ├── engagement.yaml
  │     ├── scope.json
  │     ├── workspace/       (0700)
  │     ├── evidence/
  │     ├── reports/
  │     ├── secrets.json     (0600)
  │     └── audit.jsonl
  └── set current (unless --no-current)

container create/start
  ├── create per-engagement internal bridge
  │     └── isolated gateway mode: no host address
  ├── create runner from ContainerSpec
  │     ├── --cap-drop ALL
  │     ├── --security-opt no-new-privileges:true
  │     ├── read-only root, tmpfs /tmp and /run
  │     ├── non-root uid/gid
  │     └── only workspace + read-only scope mounted
  └── post-create inspection; mismatch => remove

shell / run
  ├── ensure container exists and is running
  ├── execute inside the runner
  └── audit shell.opened/closed or command.executed (argv redacted)

engagement export/import
  ├── export: verifiable tar.gz of workspace, evidence, reports, audit
  │           (secrets only with --with-secrets)
  ├── import: verify manifest, checksums, and audit chain, then restore
  └── import --as ID / --force to rename or replace

engagement archive/destroy
  ├── archive: mark archived and clear the current pointer; data stays
  └── destroy: remove container, network, workspace, evidence, reports,
               secrets, audit; refuse unmanaged resources
```

---

## 5. Interactive menu (TUI)

```bash
uv run haibox tui
```

The menu is a thin dispatcher over the same CLI commands, so all validation and
audit behaviour is identical. It offers:

- **Engagements** — list, create, show, select.
- **Containers** — list, start, stop, logs, and the shell command to run.
- **Images** — list, inspect, build, verify, scan.
- **Evidence** — list, add, verify.
- **Audit** — verify, tail.
- **Scope** — show, check.
- **Doctor** and **Environment information**.

Interactive shell sessions are not run inside the menu; the menu prints the
exact `haibox shell <id>` command so the terminal is handed to Docker directly.
`--yes` makes the menu non-interactive for confirmations; `--quiet` hides the
banner and status panel.

---

## 6. Global options

These options come before the command:

| Option | Effect |
|---|---|
| `--data-dir PATH` | Override the XDG data directory. |
| `--config-dir PATH` | Override the XDG configuration directory. |
| `--config PATH` | Use a specific configuration file. |
| `-v`, `--verbose` | Verbose diagnostics. Repeatable. |
| `-q`, `--quiet` | Suppress non-error output. Errors still print. |
| `--color` | Force colour output. |
| `--no-color` | Disable colour output. Also honours `NO_COLOR`. |
| `--json` | Prefer machine-readable JSON where a command supports it. |
| `-y`, `--yes` | Assume yes for confirmation prompts. |
| `--debug` | Show tracebacks for unexpected errors. |
| `-V`, `--version` | Print the version and exit. |
| `--install-completion` | Install shell completion for the current shell. |
| `--show-completion` | Print the completion script. |

Colour is semantic: success is green, warnings yellow, errors red, headings
magenta, muted text dim. `NO_COLOR=1` and `--no-color` are equivalent for
disabling it.

---

## 7. Command reference

### 7.1 Top level

| Command | Purpose |
|---|---|
| `version` | Print the version. |
| `init [--force]` | Write the default configuration. |
| `doctor [--json]` | Check directories, profiles, endpoint policy, daemon. |
| `preflight [--engagement ID] [--json] [--min-free-gb N] [--max-workspace-gb N]` | One readiness gate: environment, engagement, scope binding and window, both hash chains, the stores, the image, and disk. Exits 1 on any failed check. |
| `up [ID] [--profile] [--target] [--build] [--shell/--no-shell]` | Resolve or create the engagement, build the image only with `--build`, start the runner through the validated path, and open a shell. |
| `info [--json]` | Show version, paths, Docker endpoint, profiles, images, current engagement. |
| `tui` | Interactive menu. |
| `shell [--action-class CLASS] [--transcript]` | Open an interactive shell in the current engagement runner. |
| `run [--action-class CLASS] [--check-only] [--skip-scope-check] [--transcript] -- CMD...` | Run a one-off command in the runner. Target literals in argv are checked against the scope; an out-of-scope literal exits 3. `--check-only` evaluates the gate without executing. `exploit` requires an explicit confirmation. |
| `config init/show/path` | Configuration helpers. |

### 7.2 `engagement`

| Command | Purpose |
|---|---|
| `init [ID] [options]` | Create an engagement. Options: `--name`, `--profile`, `--target` (repeatable), `--exclude` (repeatable), `--allowed-port` (repeatable), `--scope-notes`, `--authorized-by`, `--authorization-ref`, `--not-before`, `--expires`, `--image`, `--cpus`, `--memory`, `--pids-limit`, `--uid`, `--gid`, `--notes`, `--health-cmd` (plus `--health-interval`, `--health-timeout`, `--health-retries`, `--health-start-period`), `--allow-empty-scope`, `--no-current`, `--network` (`isolated`, `scoped`, or `none`), `--egress-proxy`, `--egress-port`, `--require-vpn NAME`. `--workspace-quota` is **refused**: strict workspace quotas are not enforced by this build (see below). |
| `list` | List engagements with status and profile. |
| `show [ID] [--json]` | Show one engagement. |
| `use ID` | Set the current engagement. |
| `current` | Print the current engagement. |
| `archive [ID]` | Stop the runner and the egress proxy, mark archived, and clear the current pointer; data stays in place. |
| `export [ID] [-o PATH] [--with-secrets]` | Write a verifiable archive and print its SHA-256. |
| `import ARCHIVE [--as ID] [--force] [--check]` | Verify and restore; `--check` verifies only. |
| `destroy [ID] [--force] [--yes]` | Delete the engagement and its local data. |
| `usage [ID] [--max-workspace-gb N] [--json]` | Measure workspace, evidence, reports, and logs. Exits 1 over the limit. Measurement only: no quota is enforced. |

### 7.3 `container`

| Command | Purpose |
|---|---|
| `create [ID]` | Create the runner without starting it. |
| `start [ID]` | Start the runner. |
| `stop [ID]` | Stop the runner. |
| `restart [ID]` | Restart the runner. |
| `rm [ID] [--force] [--yes]` | Remove the runner. |
| `ps [--all/--running]` | List HAIBOX-managed containers with their health state. |
| `inspect [ID]` | Print container info as JSON. |
| `stats [ID]` | One read-only `docker stats` sample plus uptime and the current workspace usage. |
| `logs [ID] [-n N]` | Show container logs. |

### 7.4 `image`

| Command | Purpose |
|---|---|
| `list` | List image definitions, status, image reference, tool count. |
| `inspect NAME` | Print the manifest. |
| `build NAME [--no-cache] [--platform] [--reuse-dependencies]` | Build from the pinned manifest; local `depends_on` bases are built first unless explicitly reused. |
| `verify NAME [--timeout]` | Run manifest verification commands as a non-root user, attributed per tool; a tool with `verify_version: true` also has its pinned version asserted. |
| `inventory NAME [--json] [--output PATH]` | Print the manifest-derived tool inventory, optionally writing it to a private file. |
| `scan NAME [--timeout]` | Run Trivy, falling back to Grype when Trivy cannot scan the image OS, with the image-local ignore file. Exits non-zero on HIGH/CRITICAL findings, scanner failure, or an uncovered report. |

### 7.5 `scope`

| Command | Purpose |
|---|---|
| `show [--engagement ID]` | Print the scope file. |
| `check TARGET [--port N] [--engagement ID]` | Evaluate a target; exits non-zero if denied. |
| `validate [ID] [--file PATH] [--allow-empty]` | Compile every entry; exits non-zero on anything the matcher would reject. |
| `diff FILE [--engagement ID]` | Compare the frozen scope with a proposed file; exits 1 when they differ. |
| `edit [ID] [--file PATH] [--yes] [--allow-empty]` | Open an editor (or apply a file), validate, confirm, then re-freeze with an audit entry. If the egress proxy is running it is restarted, which drops existing proxied connections and reloads the new scope. |
| `binding [ID] [--json]` | Show whether the scope file matches the hash recorded in the audit chain and whether its window is open. Exits 1 when it does not. |
| `bind [ID] [--yes] [--allow-empty]` | Re-attest the current scope and record its hash in the audit chain. Refuses a file that no longer matches the frozen snapshot. |

### 7.6 `evidence`

| Command | Purpose |
|---|---|
| `add PATH [--note] [--tag] [--engagement ID]` | Copy a file into the host-side evidence store and record its SHA-256. |
| `list [--tag TAG] [--engagement ID]` | List entries, optionally filtered by tag. |
| `search [QUERY] [--tag TAG] [--contents] [--max-bytes N]` | Search id, name, note, and tags; `--contents` also scans stored bytes (capped per file, binary files skipped). |
| `verify [--engagement ID]` | Verify every file against the manifest. |
| `add PATH [--command-id cmd-...]` | Link the evidence to the command that produced it. |
| `rm ID [--yes]` | Remove a file and its manifest entry. |
| `prune --older-than DAYS [--tag TAG] [--apply] [--yes]` | List old evidence; with `--apply` delete it and audit every id, hash, and size. |

### 7.7 `secret`

| Command | Purpose |
|---|---|
| `set NAME [--engagement ID]` | Store a secret without echoing it. |
| `list [--engagement ID]` | List names and timestamps; values are never printed. |
| `rm NAME [--yes]` | Remove a secret. |

### 7.8 `audit`

| Command | Purpose |
|---|---|
| `verify [--engagement ID]` | Verify the hash chain; for an engagement it also verifies the command log and every audit back-link. |
| `tail [-n N] [--engagement ID]` | Print recent entries. |
| `sink-status [--chain NAME]` | Compare every chain with its off-VM copy; exits 1 when a copy is behind, divergent, ahead, or corrupt. |
| `sink-reconcile [--chain NAME]` | Append the local entries the sink is missing. Only appends; a divergent, ahead, or corrupt sink is refused. |
| `commands [-n N] [--engagement ID]` | Print recent command-log entries with the redacted argv, class, exit code, and duration. |

#### The off-VM sink

`sink.path` points at a directory on another host or another volume (a
network share, a removable disk, a second machine). Audit entries are
appended to the sink copy of the chain and evidence artifacts are copied into
it read-only:

```yaml
sink:
  enabled: true
  path: /mnt/evidence-sink
```

Nothing in the sink is ever rewritten or removed, and a second copy of an
evidence id is refused. The local chain stays authoritative; when the sink is
configured and the copy fails, the command reports the failure instead of
pretending the data left the workstation.

A failed copy leaves the sink *behind*, and later writes do not append past
the gap: the proxy of the chain checks the sink tail and refuses an entry that
does not continue it. After the sink is reachable again:

```bash
uv run haibox audit sink-status      # per-chain local/sink counts and state
uv run haibox audit sink-reconcile   # append only the missing suffix
```

`sink-reconcile` refuses a sink that is divergent (the copies disagree), ahead
of the local chain, or corrupt (including a torn trailing line from an
interrupted write). It never rewrites the copy, because that would destroy
evidence; the operator has to decide which copy is authoritative.

### 7.8.1 `audit export` (SIEM ingestion)

```bash
uv run haibox audit export                         # platform chain, NDJSON to stdout
uv run haibox audit export --engagement my-lab     # one engagement, including commands
uv run haibox audit export -o /mnt/siem/haibox.ndjson
```

The export is a read-only newline-delimited JSON stream for a collector. Each
row carries `format: haibox-audit-export/v1`, `kind` (`audit` or `command`),
`source` (the chain name), and the original sequence, hashes, and links, so the
collector can verify the chain without trusting this workstation. Both chains
are verified on the exact rows that are emitted: a broken audit chain, a broken
command chain, or a missing command back-link produces no output and a non-zero
exit. Every value is redacted again on export, so a historical row written
before a redaction fix cannot leak a credential.

With `--output`, the same bytes are also written to a host file with mode
0600; a symbolic link or non-regular target is refused. The export is host-only
and never mounts anything into a runner. It records `audit.exported` in the
audit chain after a successful write.

### 7.9 `vault`

The `haibox-vault` identity owns the secret stores and the audit chains, so
the files are not owned by the account a runner uses. The identity is a
numeric uid/gid, not a system account: HAIBOX does not manage host users.

| Command | Purpose |
|---|---|
| `status [--json]` | Report the vault path, the identity, the owner, the mode, and what still keeps the vault from being usable. |
| `init` | Create the vault layout (mode 0700) and hand it to the identity. As a non-root user the command prints the `chown` an administrator has to run. |
| `migrate [--engagement ID]` | Move the legacy secret store and audit chains into the vault. Every file is copied, verified byte for byte, and only then removed. |

With no identity configured the layout is unchanged and `vault status` reports
the vault as unprovisioned. With an identity configured the store and the
chains move out of the engagement directory, and every read and write checks
the ownership and the mode — a mis-provisioned vault **fails closed** instead
of silently falling back to operator-owned state.

Configure the identity in the configuration file:

```yaml
vault:
  uid: 65532
  gid: 65532
  name: haibox-vault
  path: /var/lib/haibox-vault
```

### 7.10 `report`

| Command | Purpose |
|---|---|
| `build [--format md|pdf] [-o PATH]` | Write a scaffold from the snapshot, evidence, findings, commands, and audit chain. PDF needs `pandoc`. |
| `list` | List generated reports. |
| `finding add TITLE --severity S [--description] [--evidence ID ...] [--command-id cmd-...] [--recommendation] [--status] [--json]` | Record a finding, refusing an evidence or command id that does not resolve. |
| `finding list [--severity] [--status] [--json]` / `finding status ID STATUS` / `finding rm ID [--yes]` | Manage findings. |

### 7.11 `vpn`

| Command | Purpose |
|---|---|
| `add NAME --config PATH [--vpn-type] [--description] [--mode full\|split] [--route CIDR ...] [--force]` | Validate and store a host-only profile. Use `split` plus one or more private `--route` CIDRs for lab VPNs such as HTB/THM; `full` (default) requires a default route through the tunnel. |
| `list` / `show NAME` | Metadata only; secret material is never printed. |
| `remove NAME [--yes]` | Remove a profile. |
| `up NAME` / `down NAME` | Start/stop the separate gateway container. |
| `verify NAME [--host-public-ip IP] [--json]` | Verify that the gateway has a real tunnel, not only a running container. |
| `status [NAME] [--json]` | Gateway state and the fail-closed tunnel verdict. |

Split mode verifies that the declared lab routes use the tunnel interface;
full mode verifies that the default route uses it. Neither mode proves that a
runner uses the tunnel.

The trusted VPN gateway image is experimental: it builds and verifies, but its
scan gate is red (114 HIGH, 0 CRITICAL), so it is not production-ready. `vpn up`
fails cleanly if the image or the tunnel is missing. Runner routing and the kill
switch are **not** implemented:
even a verified gateway does not carry runner traffic. An engagement created
with `--require-vpn NAME` refuses to start until that gateway is verified.

### 7.12 `custom-tools`

| Command | Purpose |
|---|---|
| `init` | Create `custom-tools/`, `bin/`, `share/`, and an empty manifest. |
| `add NAME SOURCE [--description TEXT] [--profile NAME]... [--force]` | Copy a regular host file into `bin/NAME` (mode 0755), record its SHA-256 digest, and optionally scope it to one or more profiles. |
| `list` / `--json` | Show registered tool names, paths, profile scopes, descriptions, and truncated digests. |
| `show PROFILE [--json]` | Show the tools that profile's runners would actually receive, plus the rendered mount path. |
| `remove NAME [--yes]` | Remove the registered tool and its file. |
| `path` | Print the host custom-tools directory. |
| `verify [--profile NAME]` | Structurally verify directories, symlinks, permissions, and digests without executing anything; with `--profile`, also report that profile's render and mount. |
| `check-reader --uid UID --gid GID [--profile NAME]` | Check that a runner identity can read the mounted files, or the rendered mount for one profile. |

Tools are global unless `--profile` narrows them. Scoping is enforced by
materialisation: HAIBOX copies only the tools a profile may see into
`custom-tools/rendered/<profile>/` and mounts that copy, so a tool scoped to
another profile is absent from the mount rather than merely off `PATH`. A
profile with no visible tools gets no mount and no `PATH` change.

```bash
haibox custom-tools add webshell ~/tools/webshell --profile web-security
haibox custom-tools add osint-helper ~/tools/osint-helper --profile osint
haibox custom-tools add wordlist.sh ~/tools/wordlist.sh   # every profile
haibox custom-tools show web-security
```

Put self-contained executables in `bin/` or data in `share/`; the image supplies
interpreters and libraries. HAIBOX refuses symlinks, files larger than 64 MiB,
invalid names, unknown profile names, and paths outside `bin/`. It does not run
setup scripts on the host or modify a runner image. Container create/start fail
closed when the directory is broken or the runner UID/GID cannot read it, and
refuse to start silently without tools you registered. Root `--json` goes before
the subcommand, for example `haibox --json custom-tools list`.

### 7.13 `broker`

| Command | Purpose |
|---|---|
| `init ENGAGEMENT [--force]` | Mint the bearer token (digest written mode 0600) and print the token once. |
| `show ENGAGEMENT [--json]` | Print the ceiling, approved operations, and whether a token is configured. |
| `verify ENGAGEMENT --token-stdin` | Check a presented token and the policy; refuse on a mismatch. |
| `decide ENGAGEMENT OPERATION [--action-class CLASS] --token-stdin` | Evaluate one request; exit 1 when refused. |
| `serve ENGAGEMENT [--socket PATH] [--once]` | Serve the policy over a local Unix socket; read-only handlers only. |

The broker is the restricted AI lane (ADR-0020). It stores only a SHA-256 of
the token, compares in constant time, and enforces a per-engagement action
ceiling that can never be `exploit`. `exploit` and mutating operations
(`container.rm`, `secret.read`, and the like) are refused before anything
runs. `serve` binds a mode-0600 socket in a 0700 directory, accepts only the
owning OS user via `SO_PEERCRED`, and dispatches only `engagement.status`,
`scope.show`, and `container.status`; there is no command passthrough and
`run` has no handler. The model adapter and AI runner image are not
implemented yet, and the manual lane is unchanged. Pass `--token-stdin`
rather than `--token` to keep the secret out of shell history and process
listings.

### 7.14 `gui`

| Command | Purpose |
|---|---|
| `start [ID]` | Start a GUI session for an engagement. |
| `attach [ID] [--socket PATH]` | Serve the session on a local Unix-domain socket. |
| `stop [ID]` | Stop the session and remove both credential copies. |
| `status [ID]` | Show the state of the session. |

The GUI is **not enabled**. While the GUI image is experimental, every command
refuses with a message that names the reason, for example:

```text
error: the GUI is not enabled: the GUI image haibox/gui:0.1.0 is experimental,
not active; promote it in images/gui/manifest.yaml after the image gate is accepted
```

There is no user-facing flag that enables it. The gate is the status of the
GUI image in the catalog the CLI resolves, which is an owner decision; an
operator who can change that catalog can also change the gate, which is the
same trust level as changing the image definition itself.

`gui status` and `gui stop` are never gated, so an existing session can always
be inspected and revoked. A GUI session also requires the engagement to use
the `isolated` network profile, to have an empty external target scope, and to
use the approved GUI image.

---

## 8. Images

An image definition is a directory under `images/`:

```text
images/web-security/
  Dockerfile
  manifest.yaml
  trivyignore.yaml       (optional, scoped suppressions only)
  gomod/                 (pinned Go requirement sets)
  module-requirements.txt (versions each tool must embed)
  forbidden-modules.txt   (versions no binary may embed)
  check-modules.sh        (the metadata check the build runs)
  smoke.sh                (the in-image functional smoke test)
```

The manifest is the source of truth for the base digest, Debian snapshot, build
args, pinned tool versions, and verification commands. The builder labels the
image with a digest of the tool list, so drift is detectable.

The Web Security image builds its Go tools from the source of the pinned
upstream releases with the requirement sets in `gomod/`. The build reads the
module metadata of every binary and checks it against
`module-requirements.txt` and `forbidden-modules.txt`, so an image that
regresses to a vulnerable module version fails the build.
`scripts/smoke-web-security.sh` runs the same check against the shipped image.

```bash
uv run haibox image list
uv run haibox image build web-security
uv run haibox image verify web-security
uv run haibox image scan web-security
scripts/smoke-web-security.sh
```

`image verify` runs every `verify` command from the manifest in an ephemeral
container as uid/gid `65534`, with no network. It fails on the first non-zero
command.

`image scan` uses Trivy when present, then Grype. It passes only the image-local
`trivyignore.yaml`; there is no global suppression file and no
`--ignore-unfixed`. Trivy must return an `os-pkgs` result with a package
inventory, and Grype must return a complete image target and a valid database.
A non-zero exit means HIGH/CRITICAL findings remain, the scanner failed, or the
report did not prove OS package coverage.

### Current image status

| Image | Status | Notes |
|---|---|---|
| `web-security` | Active, built | Debian 13 snapshot, 15 pinned tools. |
| `core` | Active, built | Shared Debian 13 snapshot base, 18 tools. |
| `network-security` | Active, built | Core plus capture, DNS, and discovery tools. |
| `ad-security` | Experimental, built | Impacket, Kerberos, LDAP, and SMB tooling; verification passed. |
| `osint` | Experimental, built | DNS, metadata, and public-source tooling; verification passed. |
| `full` | Experimental, built | Combined Web + Network + AD + OSINT package set; verification passed. |

Image definitions declare local dependencies. `haibox image build full`
builds the declared bases in order and rejects dependency cycles;
`--reuse-dependencies` skips an exact local tag that is already present. All
six images build and verify, and each has a recorded Trivy scan, so no variant
is vulnerability-cleared. The base images are pinned to a Debian snapshot and
a base digest. The variants are not: `ad-security`, `osint`, `full`, and
`network-security` build `FROM` mutable local tags (`haibox/core:0.1.0` and
`haibox/web-security:0.1.0`), and `--reuse-dependencies` reuses a tag that
exists. Before you compare a local build with a recorded baseline, check the
digest of every dependency named in the catalog — the digests are in
[`image-catalog.md`](image-catalog.md) — and rebuild rather than reuse a tag
whose digest differs. Reproducing a recorded result means more than matching
a digest: a fresh build needs its own `image verify` run and its own scan
against a scanner database of the same date, because the recorded baselines
belong to the artifacts and the database of 2026-11-17. The verification and
scan results of all six images are recorded in
[`image-validation.md`](image-validation.md) and
[`image-catalog.md`](image-catalog.md); the top-level `README.md` points at
the same evidence.

---

## 9. Security model in practice

- The runner network is a per-engagement internal bridge with Docker's
  `isolated` gateway mode. The host has no address on the bridge, and the runner
  has no default route.
- `--cap-drop ALL`; a profile may add only `NET_RAW` or `NET_BIND_SERVICE`.
- `--security-opt no-new-privileges:true`; read-only root; `tmpfs` for `/tmp`
  and `/run`; non-root uid/gid.
- Only the workspace is writable. The scope file is read-only. Secrets,
  evidence, reports, and audit logs are host-only.
- Container creation is followed by an inspection that compares the actual
  shape to `ContainerSpec`; a mismatch removes the container.
- HAIBOX refuses to operate on containers and networks that lack its managed
  labels.
- The scope matcher never resolves hostnames, exclusions always win, and a port
  allowlist requires a port. This makes ambiguous targets deny, not allow.
- The scope records who authorised it, under which reference, for which window,
  and is bound by hash to the engagement snapshot and the hash-chained audit
  log. A drifted, unbound, or expired scope stops a runner from starting.
- Every executed command is recorded in a hash-chained command log with its
  redacted argv, action class, scope decision, exit code, and duration. Each
  entry is referenced by hash from the audit chain, and `audit verify
  --engagement` checks both.
- `exploit`-class commands require an explicit confirmation that `--yes` does
  not satisfy. This is the primitive a future AI broker will be held to.
- Transcript capture is off by default and opt-in per command. The runner's
  copy is read through a no-follow descriptor, redacted in memory, stored as
  evidence linked to the command, and then removed from the workspace — the raw
  transcript does not survive the session. Redaction is pattern-based, so treat
  the stored transcript as potentially sensitive even after redaction.

The isolated profile blocks host services, the host LAN, Docker bridges, public
IPv4/IPv6, DNS, HTTP, and the metadata address. Container-to-container traffic on
the same engagement network still works.

### The `scoped` profile

`scoped` is opt-in via `network.profile = "scoped"` in the configuration. It
builds on the isolated shape and adds a per-engagement nftables table
(`inet haibox-<id>`) whose `input` chain drops host-bound traffic from the
engagement bridge and whose `forward` chain carries the scope allowlist with a
`drop` default. The allowlist is compiled the way the scope matcher decides it,
ports included: an entry that names a port is accepted on that port only, and a
port the scope port allow-list excludes produces no accept at all, so the
network layer is never wider than the matcher. A scoped runner is refused unless
that policy is applied and read back successfully, and a scope containing
hostnames is refused at creation time rather than partly enforced.

Two limits matter before you use it:

- **The policy is not yet verified on a real Docker endpoint.** The generated
  rulesets have been loaded in a real kernel with `unshare -rn nft -f` and read
  back, and the host-bound block has been demonstrated at packet level inside
  `unshare -rmn`; neither touches Docker. Negative integration tests — proving an
  out-of-scope connection is dropped even when the tool ignores the scope file,
  and that Docker's own `FORWARD` rules cannot accept what this table drops —
  are open M2 work and need a root-capable Docker host. See ADR-0012.
- **A scoped runner without the egress proxy has no external egress at all.**
  The runner has no default route, so it cannot reach an authorized external
  target either: `scoped` without the proxy is strictly more restrictive than
  the scope file, never less. The proxy (below) is the supported path to an
  authorized external target.

### Controlled egress with the proxy

The scope-enforcing proxy gives a `scoped` runner a controlled path to the
targets the scope names (ADR-0013):

```bash
uv run haibox engagement init my-lab \
  --target 10.10.20.5 --allowed-port 443 \
  --network scoped --egress-proxy
```

`--network scoped` puts the engagement on the scoped network shape; the
built-in profiles are `isolated`, so the network mode is chosen explicitly.
`--egress-proxy` adds the proxy and fails if the engagement is not `scoped`.
`--egress-port` changes the port the proxy listens on (default `3129`).

What changes:

- The proxy runs in its own container, `haibox-egress-<id>`. It joins the
  engagement network and, second, an *egress segment* — a plain bridge with a
  default route that no runner joins, so it is the only path off the host a
  scoped runner can use.
- The runner keeps no route and no capability. It gains `HTTP_PROXY` and
  `HTTPS_PROXY` pointing at the proxy, with an empty `NO_PROXY`.
- The proxy applies the same matcher as the CLI: a destination the scope does
  not authorise is refused with `403` before a socket is opened, exclusions
  win over the allow-list, and the loopback, link-local, and metadata ranges
  are refused whatever the scope says.
- The proxy is not privileged: no capabilities, no devices, no published
  port, a read-only root filesystem, and two read-only mounts (the scope file
  and the platform package it runs from). It runs from `haibox/core`, which
  has Python and the standard library.
- `haibox container start` creates and starts the proxy before the runner and
  removes it with the runner; `haibox engagement destroy` removes the proxy
  and the egress segment.

Two properties to keep in mind:

- **A tool that ignores the proxy variables gets no egress.** That is the
  intended failure mode, but it means a tool that does its own networking
  (a raw socket, a non-HTTP protocol) cannot work through the proxy. The
  proxy speaks HTTP and `CONNECT` only.
- **The scope is the authority for what the proxy may reach, but it is not
  enough for private space.** A hostname entry authorises the public addresses
  that name resolves to; a private or reserved address (RFC1918, ULA,
  loopback, link-local, metadata) must also be named explicitly as an address
  or CIDR. The proxy resolves a name once, validates every answer, and
  connects to a validated numeric address, so DNS rebinding cannot move the
  connection. The Docker host (the egress-segment gateway) is refused even if
  the scope names it.
- **A scope change restarts the proxy.** The proxy reads the scope file once,
  and `haibox scope edit` restarts it after writing the new scope. Existing
  proxied connections are dropped, and if the proxy does not come back the
  command fails and the runner has no egress. The engagement's nftables
  allowlist is rewritten to the new scope at the same time whenever the runner
  exists; if it cannot be, the runner is stopped instead of running under the
  older, wider table. `container start`/`restart` and the implicit start in `run`/`shell`
  re-apply and verify the table, so a runner never starts without its policy
  after a host reboot. A
  stopped proxy stays stopped. Archiving or destroying the engagement stops
  the proxy and the runner.

### Workspace quota

`--workspace-quota` is **not available** in this build. The workspace is an
independently bind-mounted host directory, so Docker's `--storage-opt size=`
(which bounds the container's writable layer, and the root filesystem is
read-only anyway) does not bound it, and a start-time size check is bypassed by
writing afterwards. The flag is refused with an explicit error rather than
accepting a limit that nothing enforces; strict enforcement needs a filesystem
project quota on a dedicated volume and root, and is tracked as a release
blocker in `docs/roadmap.md`. `haibox container stats` still reports current
workspace usage.

### What the scope file is not

The scope file is a safety control, not a legal authorisation. Under the default
`isolated` profile it does not enforce reachability at the network layer; the
runner has no route, so a tool that ignores the file fails, but the scope is not
what stops it. Under `scoped` the scope addresses, exclusions and per-entry ports
are compiled into the host policy, but that policy has only been exercised
against a real kernel inside a private namespace, not against Docker, and
`scoped` allows no external target at all unless the egress proxy is
enabled.

---

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| `doctor` fails on Docker | `docker context ls`; the context must exist and the daemon must answer. |
| `image build` runs out of memory | BuildKit apt layers are split; keep `GOMAXPROCS=2` and `-p=2`. Close other builds. |
| `image scan` exits 1 | Read the table; findings are real. Check `docs/vulnerability-risk-register.md` before changing pins. |
| `run` exits 3 without running | A target literal in argv is out of scope. Check it with `haibox scope check`; `--check-only` shows the gate result. |
| A runner refuses to start with a scope error | The scope drifted, is unbound, or its window closed. Run `haibox scope binding`, review, then `haibox scope bind` or `haibox scope edit`. |
| `preflight` fails on the command log or audit chain | Something edited the host data directory. Keep the files, run `haibox audit verify --engagement ID`, and do not delete the engagement. |
| Container is removed after creation | The post-create inspection found a shape mismatch. Run with `-v` and inspect the Docker command in the audit log. |
| `scope check` denies a valid target | The matcher does not resolve hostnames. Use an IP/CIDR, and remember exclusions win. |
| Shell exits 127 | The image has no `/bin/bash`; the CLI falls back to `/bin/sh`. |
| TUI shows no profiles | The built-ins are counted from the package; a missing package data directory is an installation error. |

Logs:

- global audit: `~/.local/share/haibox/logs/audit.jsonl`
- per-engagement audit: `~/.local/share/haibox/engagements/<id>/audit.jsonl`
- Docker command records: `docker.command` entries in the same chain

---

## 11. Development and verification

```bash
uv sync --extra dev
uv run ruff check .
uv run mypy src
uv run pytest -q tests/unit
HAIBOX_RUN_INTEGRATION=1 uv run pytest -q tests/integration/test_docker_smoke.py
```

The integration tests create a real container and network, then remove them.
They are skipped unless `HAIBOX_RUN_INTEGRATION=1` and the `haibox` context is
available. Set `HAIBOX_TEST_IMAGE` to test the container shape with an
already-present image.

Image checks:

```bash
uv run haibox image build web-security
uv run haibox image verify web-security
uv run haibox image scan web-security
TRIVY_BIN=trivy bash scripts/verify-trivy-suppressions.sh \
  haibox/web-security:0.1.0 images/web-security/trivyignore.yaml
```

See [`architecture.md`](architecture.md), [`threat-model.md`](threat-model.md),
[`roadmap.md`](roadmap.md), and the ADRs for the design rationale.
