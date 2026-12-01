# Architecture

HAIBOX is an isolation-first, manual-first penetration-testing platform. This
document describes the current architecture, the trust boundaries it assumes,
and the seams reserved for VPN and AI work.

> **Implementation status.** The unit suite, lint, and type checks pass on
> Fedora. Direct Docker on Fedora is the primary development and runtime
> target; a dedicated Linux server is the production target; a KVM VM is an
> optional high-assurance deployment. The Web Security, Core, and Network
> Security images build and verify; the Trivy scan gate remains open on
> dependency findings. Statements below describe implemented behaviour unless a
> section explicitly marks a gap.

## 1. Design goals

1. **One engagement, one network, isolated containers.** An engagement cannot
   address another engagement's container, workspace, secrets, or evidence.
   Today an engagement has one runner. ADR-0021 (design only) would allow a
   second, AI-role container in the same engagement, built by the same
   validated spec path, so isolation stays per-container while the cardinality
   changes from one to at most two.
2. **The host is the trusted computing base.** Secrets, evidence, reports, and
   audit logs live on the host and are never mounted into an engagement.
3. **Deny by default.** Every container option is constructed by
   `ContainerSpec`; there is no pass-through of arbitrary Docker flags.
4. **The manual lane works without AI.** The AI broker is an optional,
   restricted client of the same runtime interface, not a prerequisite.
5. **Fail closed.** An empty scope denies everything. An unknown profile, an
   unmanaged container, or a missing dedicated Docker context is an error, not
   a warning.

## 2. Deployment shape

```text
Primary: Fedora workstation or dedicated Linux server
└── Docker Engine (rootful, shared with unrelated workloads on Fedora)
    ├── haibox-<engagement>        manual runner container
    ├── haibox-<engagement>-net    internal bridge, isolated gateway mode
    └── (future) haibox-ai-<engagement>  separate AI runner
        haibox CLI (operator account)
        host-only data: secrets, evidence, reports, audit

Optional high-assurance profile:
Fedora workstation
└── KVM / libvirt
    └── haibox-lab VM  <-- the security boundary
        └── the same Docker and CLI layout as above
```

On Fedora, the host is inside the trust boundary. Rootful Docker is
root-equivalent, so a daemon compromise or container escape can become host
root. The container hardening reduces the attack surface but is not a hard
boundary. Use the optional VM or a dedicated server for hostile targets. The
runtime and CLI are identical across all three deployment profiles.

## 3. Components

### 3.1 CLI (`src/haibox/cli/`)

A Typer application. The root callback resolves `Paths`, creates the XDG
directories, loads `config.yaml`, and stores an `AppContext` on the Typer
context. Commands are thin: they validate input, call a service, write an audit
entry, and render output with Rich.

Command groups:

| Group | Responsibility |
|---|---|
| `config` | Write/show the effective configuration |
| `engagement` | Create, list, show, select, archive, destroy |
| `container` | Create/start/stop/restart/remove/inspect/logs |
| `shell`, `run` | Interactive shell and one-off command in the runner |
| `image` | List, inspect, build, verify, scan image definitions |
| `scope` | Show the mounted scope file and evaluate a target |
| `evidence` | Add, list, verify, remove host-side evidence |
| `secret` | Set, list, remove host-only secrets |
| `audit` | Verify and tail the hash chain |
| `vpn` | Store host-only profiles; start/stop a separate gateway |
| `custom-tools` | Manage a host-only tool directory mounted read-only into runners, scoped per profile |
| `doctor` | Check directories, profiles, endpoint policy, daemon |

### 3.2 Configuration and profiles (`config.py`, `profiles.py`, `models.py`)

`HAIBOXConfig` is a strict Pydantic model (`extra="forbid"`). The default
Docker setting requires a named context other than `default`; a raw `host` is
allowed as an explicit alternative.

Profiles are YAML documents validated by `Profile`. Built-ins ship under
`src/haibox/data/profiles/`; a user profile in `<config_dir>/profiles/`
overrides a built-in with the same name. A profile declares an image, network
mode, resource limits, a capability allowlist, environment, and tool names.

The security-relevant part of a profile is **frozen into the engagement** at
creation (`RuntimeSettings`). Editing a profile later cannot widen an existing
engagement.

### 3.2.1 Custom tools (`custom_tools.py`)

A single host-only directory under `<config_dir>/custom-tools/` holds registered
tools. `haibox custom-tools` registers regular files under `bin/`, records their
SHA-256 digests in a strict YAML manifest, and structurally verifies the
directory. HAIBOX never executes these files on the host and never runs a
user-provided installer.

A tool may be scoped to named profiles (`--profile web-security`). Empty scope
means global, so manifests written before the field existed still load. Scope is
enforced by materialisation, not filtering: `materialize_profile_tools()` copies
only the tools a profile may see into
`custom-tools/rendered/<profile>/`, and that copy is what gets mounted. A tool
scoped to another profile is therefore absent from the mount, not merely off
`PATH`, and a profile with no visible tools gets no mount and no `PATH` change.
The rendered manifest and per-tool digests are compared before reuse, so the
copy is skipped when nothing changed and a stale render cannot widen a scope.

For a valid directory, `ContainerSpec` adds one fixed read-only bind mount at
`/opt/haibox/custom-tools`, sets `HAIBOX_CUSTOM_TOOLS`, and prepends its `bin/`
directory to `PATH`. No profile or CLI flag can change the target, make the
mount writable, or add another custom mount. `container create`/`up` check that
the configured runner UID/GID can traverse and read the mounted files, and
refuse to start when an initialized directory is invalid, so a broken tool
directory cannot become a runner that silently lacks the tools the operator
registered. See ADR-0019.

### 3.3 Engagement lifecycle (`engagement.py`, `paths.py`)

An engagement is a directory:

```text
<data_dir>/engagements/<id>/
├── engagement.yaml     # frozen metadata, mode 0600
├── scope.json          # mounted read-only at /etc/haibox/scope.json
├── workspace/          # the only writable bind mount
│   ├── notes/
│   ├── scans/
│   ├── loot/
│   └── .home/          # HOME, XDG config/cache
├── evidence/           # host-only
├── reports/            # host-only
├── secrets.json        # host-only, mode 0600
├── findings.json       # host-only findings store
├── commands.jsonl      # host-only hash chain of executed commands
└── audit.jsonl         # host-only hash chain
```

`Paths.engagement_dir` validates every engagement ID before joining it to the
data directory. A tampered `current` pointer cannot escape the data directory.

`haibox audit export` streams the two chains as NDJSON for a SIEM collector.
It verifies the same rows it emits, re-redacts every value on the way out, and
never mounts or writes inside a runner. The optional `--output` file is host-only
and mode 0600. This is the Exegol Sentinel event-stream capability reimplemented
against HAIBOX's own tamper-evident chains: the export carries the hashes and
links so the collector can verify provenance independently.

### 3.4 Scope (`scope.py`)

Scope entries may be IP addresses, CIDR networks, hostnames, wildcard
hostnames, or URLs. Hostnames are **never resolved** by the matcher: an IP
target only matches an IP or CIDR rule, so DNS rebinding cannot silently widen
an engagement. Exclusions always win. If `allowed_ports` is non-empty, a target
without a port is denied (fail closed). A port-specific exclusion also covers a
port-less target, because the matcher cannot prove the eventual port is safe.

The scope also carries its own lifecycle (`engagement_id`, `authorized_by`,
`authorization_ref`, `not_before`, `expires`, `created_at`). `compute_scope_hash`
covers the whole document; the hash is frozen into the engagement snapshot and
recorded in the hash-chained audit log. Every path that can start or drive a
runner calls `EngagementManager.require_active_scope`, which fails closed on a
drifted file, a snapshot mismatch, a missing audit binding, or a closed
authorisation window. Read-only paths (`report`, `export`) skip the window on
purpose so evidence stays reachable after an engagement ends.

The matcher itself also enforces the window: `ScopeMatcher.check()` denies every
target when the window is closed, and `network_rules()` raises rather than
compiling an allowlist for it. That matters because `scope check` is documented
to gate a script the same way the runtime gates a container: before this, an
expired engagement still answered "allowed" to every target and the network
layer compiled a complete allowlist that the CLI would refuse to apply. The
proxy evaluates the same window when it builds rules from the raw scope file,
so it cannot keep forwarding for an engagement the platform has refused to
start.

The matcher is a policy decision, not an enforcement mechanism. Network-level
enforcement is the separate `scoped` layer (ADR-0012); neither replaces the
other.

### 3.5 Container specification (`runtime/spec.py`)

`ContainerSpec` is a frozen dataclass. Its constructor validates the image,
name, network, UID/GID, resources, capabilities, environment, labels, and mount
paths. `to_create_args()` emits the complete `docker create` argument list:

- `--read-only`, tmpfs `/tmp` and `/run`;
- `--cap-drop ALL`, then an explicit allowlist;
- `--security-opt no-new-privileges:true`;
- `--init`, `--ipc private`, `--restart no`, PID/memory/CPU limits;
- non-root `--user`;
- exactly two bind mounts: the workspace (rw) and the scope file (ro);
- no `--privileged`, `--pid host`, `--device`, `--publish`, or `--volume`;
- an optional `--health-cmd`, which Docker runs *inside* the runner as the
  runner user, so it adds no host access and no capability. The probe is frozen
  into the engagement like the rest of the shape and is re-verified from
  `docker inspect` (`Config.Healthcheck`) after creation.

### 3.6 Runtime seam (`runtime/base.py`, `runtime/docker_cli.py`)

`ContainerRuntime` is a protocol. The manual CLI uses `DockerCli`, which:

- invokes the `docker` binary without a shell;
- always passes an explicit context or host;
- refuses the `default` context by default;
- verifies `haibox.managed=true` before destructive operations;
- re-inspects a container immediately after creation and removes it if its
  security shape differs from the specification;
- redacts credentials from logged commands (`-u`/`-U`/`--user` as well as
  `--password`; `-p` is deliberately not redacted because it means "port"
  in nmap, ssh, and nc — a `netexec ... -p <password>` still leaks and this
  residual is recorded here rather than hidden behind an ambiguous rule);
- creates and verifies the separate VPN gateway with a narrower protocol
  surface (`create_vpn_gateway`, `vpn_network_create`, `vpn_network_remove`).

The future broker implements the same protocol, so callers do not depend on the
Docker CLI shape.

### 3.7 Images (`images/`)

Each image definition is a directory with a `Dockerfile` and a `manifest.yaml`.
The manifest pins the base digest, tool versions, build arguments, and a
verification command per tool. `ImageBuilder` validates the manifest, resolves
paths inside the image directory, builds declared local `depends_on` bases in
order, rejects dependency cycles, and passes labels and build arguments to the
runtime. `ImageVerifier` runs the verification script in an ephemeral,
network-isolated, read-only, non-root container, framing each tool's output
with a random marker so output is attributed to the tool that produced it; a
tool opts into a version assertion with `verify_version` (most catalog `verify`
commands are liveness probes). `ImageScanner` is an optional host adapter for
trivy or grype; a missing scanner is an error.

`haibox.images.inventory` derives a deterministic `haibox-inventory/v1`
document from the manifest (`haibox image inventory`), and
`haibox.images.delta` normalises Trivy/Grype JSON into
`haibox-scan-summary/v1` so a scheduled rebuild can fail on *new* HIGH/CRITICAL
findings while known, unfixed findings stay documented. See ADR-0015.

The catalog ships six definitions: `core` (shared base), `network-security`,
`web-security`, `ad-security`, `osint`, and `full`. The Web Security image is
the reference artifact for the scan gate. Core and Network Security are active;
AD Security, OSINT, and Full are built but remain experimental until their
scans are recorded. In addition there are two experimental images outside the
pentest catalog: `gui` (the Xpra session server) and the trusted `vpn-gateway`
image (`haibox/vpn-gateway:0.1.0`). The gateway is a minimal Debian trixie slim
image with OpenVPN, WireGuard tools, iproute2, wget, and ca-certificates. Its
definition was built and verified against real Docker on 2026-11-29, but its
scan gate is red (114 HIGH, 0 CRITICAL) and there is no production claim. See [`image-catalog.md`](image-catalog.md) and
[`image-validation.md`](image-validation.md).

### 3.8 Host-only stores

- **Audit** (`audit.py`): JSON Lines, each entry hashes the previous hash.
  Tamper-evident, not tamper-proof. The log is created mode 0600 with
  `O_NOFOLLOW`; symlinks are rejected.
- **Evidence** (`evidence.py`): files are copied into the host-only evidence
  directory, hashed with SHA-256, made read-only, and recorded in a manifest.
  Sources that are symlinks (or contain symlinked components) are rejected.
  Copying uses a temporary file and `os.replace`, so the stored hash describes
  the stored bytes.
- **Secrets** (`secrets.py`): a mode-0600 JSON file. Plaintext at rest.
  Without a vault identity the file is owned by the operator account and the
  MVP does not claim protection against a compromised operator account. With a
  configured vault identity the store lives in the vault and is owned by that
  identity (ADR-0016).
- **Vault** (`vault.py`): the `haibox-vault` identity that owns the secret
  stores and the audit chains. The identity is a numeric uid/gid, not a system
  account: HAIBOX does not manage host users. When it is configured, the
  secret store and the audit chains move out of the engagement directory, and
  every read and write checks that the identity owns them and that nothing is
  reachable by group or other. A mis-provisioned vault fails closed.
- **Off-VM sink** (`sink.py`): an append-only copy of the audit chains and the
  evidence artifacts on another host or volume. Audit entries are appended,
  evidence is copied read-only, an existing entry is never overwritten, and a
  failed copy fails the command that triggered it (ADR-0016).
- **Secrets** (`secrets.py`): a mode-0600 JSON file. Plaintext at rest; the
  MVP relies on host filesystem permissions and does not claim protection
  against a compromised operator account.
- **Commands** (`commandlog.py`): append-only JSON Lines, hash-chained like the
  audit log. Each entry records the redacted argv, the action class, the scope
  decision, exit code, duration, and container. A `command.executed` audit
  entry carries the entry's id and hash, and `audit verify --engagement`
  checks both chains and every link.
- **Findings** (`findings.py`): `findings.json` with severity, status, evidence
  ids, and an optional command id. References are validated at write time and
  marked unresolved at render time if they disappear later.
- **Transcripts** (`transcript.py`): opt-in capture through `script` inside the
  runner. The workspace file is runner-controlled, so it is read through a
  no-follow descriptor, required to be a regular file, redacted in memory, and
  stored through `EvidenceStore.add_bytes` as evidence tagged `transcript` and
  linked to the command that produced it; the workspace entry is then unlinked.
  Nothing rewrites an untrusted inode, and no raw transcript survives.
- **Usage and retention** (`retention.py`): measured footprint per engagement,
  and a dry-run-by-default evidence prune whose deletions are audited with id,
  hash, and size.
- **VPN profiles** (`vpn.py`): `<data_dir>/vpn/<name>/` with `profile.yaml`
  metadata and `vpn.conf`, both mode 0600, inside a mode-0700 directory.
  Symlinks, oversized files, and hook/script directives are rejected. The
  configuration is never printed and is never mounted into an engagement
  runner. The trusted gateway receives it read-only.

## 4. Request flow: create an engagement

```text
operator
  │ haibox engagement init demo --target 10.10.20.5
  ▼
CLI validates arguments
  ▼
EngagementManager.create
  ├── load_profile (built-in or user override)
  ├── freeze RuntimeSettings (uid/gid, caps, env, limits)
  ├── stamp scope lifecycle, compute scope_hash and profile_hash
  ├── create directories (mode 0700)
  ├── write scope.json (mode 0600)
  ├── write engagement.yaml (mode 0600)
  └── append engagement.created (with both hashes) to both audit logs
  ▼
operator
  │ haibox run --action-class enumerate -- nmap -sV 10.10.20.5:443
  ▼
require_active_scope (binding + window, fail closed)
  ▼
argv scope gate (unambiguous target literals; --check-only to dry run)
  ▼
container_cmd._ensure_running
  ├── ContainerSpec.from_engagement
  ├── ensure_workspace_ownership
  ├── runtime.create_container
  │     ├── ensure_network (internal, labeled)
  │     ├── docker create ...
  │     └── inspect + verify security shape
  └── runtime.start_container
  ▼
runtime.exec_capture
  ▼
CommandLog.append → command.executed audit entry (command id + hash)
  ▼
optional transcript: no-follow read → in-memory redact → evidence store →
  transcript.captured audit entry → unlink the workspace copy
```

## 5. Data classification

| Data | Location | Mounted into runner? | Protection |
|---|---|---|---|
| Workspace | engagement/workspace | yes, rw | mode 0700, owner UID/GID |
| Scope | engagement/scope.json | yes, ro | mode 0600 |
| Engagement metadata | engagement/engagement.yaml | no | mode 0600 |
| Secrets | engagement/secrets.json | no | mode 0600, plaintext |
| Evidence | engagement/evidence/ | no | files mode 0400, manifest 0600 |
| Reports | engagement/reports/ | no | mode 0700 |
| Audit | engagement/audit.jsonl + logs/audit.jsonl | no | mode 0600, hash chain |
| Commands | engagement/commands.jsonl | no | mode 0600, hash chain, linked to audit |
| Findings | engagement/findings.json | no | mode 0600 |

The separate trusted identity for secrets and audit is a planned hardening
step, not part of the current implementation. Today those files are owned by
the operator account that runs the CLI. See ADR-0002.

## 6. Security invariants

These are enforced by code and covered by the unit suite:

1. No privileged container, host network, host PID, host IPC, or devices.
2. `--cap-drop ALL` with only `NET_RAW` and `NET_BIND_SERVICE` permitted.
3. `no-new-privileges:true` and a read-only root filesystem.
4. A non-root UID/GID recorded at creation.
5. Exactly two bind mounts; only the workspace is writable.
6. Host-only data is never mounted.
7. Destructive operations require the managed label.
8. The Docker `default` context is refused unless explicitly overridden.
9. Engagement IDs cannot traverse outside the data directory.
10. Scope matching fails closed.
11. The scope is bound to the engagement snapshot and to the hash-chained audit
    log, and its authorisation window must be open before a runner starts.
    A scope file is a safety control, not legal authorisation.
12. Every executed command has exactly one command-log entry and one
    `command.executed` audit entry that references its hash.
13. The default network profile is `isolated`; a reused network without both
    gateway modes set to `isolated`, or with a host gateway, is refused. The
    `scoped` profile is held to the same shape (it must be internal, with both
    gateway modes `isolated` and no host gateway) and additionally requires a
    verified per-engagement policy before a runner is created.

### 6.1 GUI session invariants

The optional Xpra GUI is documented in
[ADR-0011](adr/0011-gui-session-in-existing-runner.md). Its runtime lives in
`src/haibox/gui/`. It is not enabled: the `haibox gui` commands refuse to run
while the GUI image is experimental, and there is no `ContainerSpec` field.
While the runtime exists, these invariants hold:

14. A GUI session is refused unless the engagement uses the `isolated` network
    profile with an empty target scope, the engagement metadata matches the
    canonical scope file, and the container is attached to exactly the
    engagement network.
15. A GUI session is never replaced before the previous server is confirmed
    terminated. The `xpra stop` exit code is advisory only; termination is
    confirmed by a bounded inspection of the container. An ambiguous result is
    a refusal, and the credential, the runtime, and the server are left
    untouched.
16. An Xpra server on the same display that does not belong to the engagement
    is reported and never signalled.
17. The GUI transport is a Unix-domain socket in an owner-controlled 0700
    directory, and the session credential is a mode-0600 file that is rotated
    on every prepare. The host copy is removed on stop; the container copy and
    the container runtime are removed only once the previous server's
    termination is confirmed.
18. The GUI runtime reaches the container only through the runtime seam. It
    builds every container command from the fixed session specification, so no
    caller can pass a container command or a runtime argument.
19. The GUI session has explicit CPU, memory, process, connection, and timeout
    limits. The CPU, memory, and process limits are a ceiling: an engagement
    whose container asks for more is refused. Every copy in the relay is
    bounded.

## 7. Known gaps

- **Network enforcement is incomplete.** The default `isolated` profile
  removes the host address from the engagement bridge, so runners cannot reach
  host services, the host LAN, public internet, or external DNS. The legacy
  `internal` profile was removed in ADR-0009 because it kept the host gateway
  reachable.

  The `scoped` profile (ADR-0012) removes the runner's default route the same
  way and adds a per-engagement nftables table with an `input` chain that closes
  the host-bound path, plus a `forward` chain that holds the scope allowlist. The
  allowlist mirrors `ScopeMatcher`, including per-entry ports and the port
  allow-list, so it is never wider than the advisory matcher; the listing is
  parsed and verified per chain before a scoped runner is created, and a
  non-internal or host-gateway scoped network is refused. A scope with a host
  name is refused at creation time. Its limits, recorded in the ADR and in
  `docs/verification-status.md`: no policy gateway container (a container
  cannot be the Docker IPAM gateway), and Docker's own `FORWARD`/`MASQUERADE`
  rules for the same bridge are not yet proven unable to accept what the
  engagement table drops.

  The scoped profile now has a controlled egress path (ADR-0016): a
  scope-enforcing proxy in its own container. The proxy joins the internal
  engagement network and, second, an *egress segment* — a plain bridge with a
  default route that no runner joins. The runner keeps no route, gains
  `HTTP_PROXY`/`HTTPS_PROXY` with an empty `NO_PROXY`, and every destination
  the scope does not authorise is refused by the proxy before a socket is
  opened; the loopback, link-local, and metadata ranges are refused whatever
  the scope says. A hostname is resolved once, every resolved address is
  validated, and the proxy connects to a validated numeric address, so DNS
  rebinding cannot move the connection out of the decision; a resolved private
  or reserved address needs an explicit scope entry, and the Docker host
  gateway of the egress segment is refused even when the scope names it. The
  proxy is not privileged and runs from `haibox/core` with the platform's own
  matcher, so it enforces the same rules the CLI shows. A scope edit restarts
  the running proxy (the scope file is a single-file bind mount that a scope
  edit replaces atomically, so a running container would otherwise keep the
  old policy), which drops existing proxied connections, and rewrites the
  engagement's nftables allowlist (a policy that cannot be rewritten stops the
  runner); archiving or
  destroying an engagement stops the proxy and the runner. The limits: the
  egress path depends on the runner's tools honouring the proxy variables (a
  tool that ignores them gets no egress, by design), and the proxy offers only
  HTTP/CONNECT — no SOCKS, UDP, raw TCP, or ICMP, so `nmap -sU`, `nmap -sS`,
  `netexec`, and `impacket` cannot use it even when configured. The end-to-end
  scoped engagement has not been exercised on a real endpoint because creating
  a scoped runner applies the host nftables policy, which needs root.
- **Docker is root-equivalent.** The operator in the `docker` group can control
  the daemon. On Fedora the host is therefore inside the trust boundary. The
  optional VM or a dedicated server is the mitigation for hostile targets.
- **Secrets are plaintext.** A configured vault identity separates them from
  the operator account (ADR-0016), but the bytes are still cleartext.
- **Audit is tamper-evident, not tamper-proof.** The off-VM sink makes a
  rewrite of the local chain detectable, not impossible.
- **No image signing or SBOM.** Build pins and labels exist; provenance does
  not.
- **The workspace quota is not enforced.** The workspace is an independently
  bind-mounted host directory, so Docker's `--storage-opt size=` (which bounds
  the writable layer) does not bound it, and a start-time size check is
  bypassed by writing after the check. A requested `--workspace-quota` is
  therefore refused instead of being silently downgraded to an advisory
  check; strict enforcement (a filesystem project quota on a dedicated volume)
  is an open release blocker. `haibox container stats` still reports workspace
  usage for visibility.
- **No live AI lane.** The broker enforcement core and local socket are built
  and unit-verified (ADR-0020): a per-engagement ceiling that can never be
  `exploit`, a deny-by-default allowlist that refuses mutating operations, and
  a constant-time bearer check against a stored digest. The socket accepts
  only the owner and dispatches only registered read-only host-state handlers.
  The model adapter and AI runner image are not built, so no AI lane can
  actually run; the manual lane is unchanged.
- **VPN routing is not implemented.** Host-only profile storage and a separate
  gateway lifecycle exist, and the trusted gateway image was built and verified
  against real Docker, but its scan gate is red; runner traffic is still not
  routed through it. A verified gateway state now gates runner start for
  engagements that name a VPN, but that gate proves the tunnel only in the
  gateway namespace: it does not route runner traffic through it.
  Transparent routing, DNS handling, and the kill switch require negative
  tests before they can be claimed (ADR-0018).
- **No public name.** "HAIBOX" is a temporary internal codename.

## 8. Deferred components

### AI broker

A separate process implementing `ContainerRuntime` over a narrow RPC. It will
run as a different identity, expose only allowlisted operations, use a separate
runner container and workspace, and never expose the Docker socket. The manual
lane remains independent.

The decision layer of that broker is built (ADR-0020, `haibox.broker`): a
pure, socket-free predicate that refuses anything above the engagement ceiling,
refuses `exploit` outright, refuses mutating operations, and authenticates a
bearer token against a stored SHA-256 digest in constant time. The local
transport is also built (`haibox.broker_socket`): a Unix socket owned by the
calling user, with bounded requests and an explicitly registered dispatcher
that has no generic passthrough. What is **not** built is the model adapter,
the AI runner image, and a `run` handler over the socket; `haibox broker` is
the host-side control surface for the decision layer and the read-only
handlers.

The collaboration model for a second, AI-role container inside one engagement
is recorded in ADR-0021 and is design only. That record also corrects several
statements about ARTEX in issue #24 that do not match the upstream source at
the cited commit: ARTEX is AGPL-3.0, it ships JWT auth (`server/auth.go`), it
does not expose `7331` and has no `ServerHost`/`ServerPort` config, its rate
limiter in `egress/` is not a domain allowlist, and its agent loop is the
external `norma` dependency rather than ARTEX code. On that basis the record
rejects code reuse and keeps only the ideas.

### VPN gateway

A dedicated trusted container or network namespace that owns the tunnel. The
trusted `vpn-gateway` image (`haibox/vpn-gateway:0.1.0`) is the experimental
image definition for this container: minimal Debian trixie slim with OpenVPN,
WireGuard tools, iproute2, wget, and ca-certificates. It was built and verified
against real Docker on 2026-11-29, but its scan gate is red; there is no
production claim. Profiles are stored
host-only and mounted read-only into the gateway, never into the runner. The
gateway may receive `NET_ADMIN` and `/dev/net/tun`; the runner never does.
Engagement runners attach to an internal network whose only route is the
gateway. If the tunnel drops, the gateway removes the route; runners have no
fallback path. Kill-switch behaviour must be tested, not assumed. Today,
`haibox/vpn_gate.py` only verifies the gateway's own tunnel state and refuses to
start a VPN-bound runner when that state is missing or unverified; the
attachment, kill switch, and DNS controls are not implemented; Docker cannot
make a container the IPAM gateway (ADR-0012). See ADR-0007 and ADR-0018.

### Default-deny network policy

A per-engagement policy applied on the Docker host (nftables) and inside the
runner (no NET_ADMIN). It must cover:

- host services (including the Docker API and the host's own services);
- the bridge gateway and link-local metadata addresses;
- DNS (both Docker's embedded resolver and external resolvers);
- IPv4 and IPv6;
- ICMP redirects and other route-changing messages;
- VPN disconnection and reconnection;
- target scope, including port-specific rules.

The scope JSON is the intended source of truth, but enforcement must be
independent of the tools running inside the container.
