# Threat model

> **Status.** The unit suite, lint, and type checks pass on Fedora. Docker
> workload validation is in progress. This document separates what the current
> code enforces and what remains a known gap. Do not treat a mitigation as
> verified until the integration suite has run against the intended endpoint.

## 1. Scope and non-goals

### In scope

- A single operator running the manual lane directly on Fedora, on a dedicated
  Linux server, or optionally inside a KVM VM.
- One container per engagement, with a per-engagement internal bridge network
  using Docker's `isolated` gateway mode (the default).
- Host-only secrets, evidence, reports, and audit logs.
- The boundary between two engagements.
- The boundary between the manual lane and the future AI lane.
- Supply-chain risk from images and tools.
- Network scope enforcement, including DNS, IPv4/IPv6, redirects, host
  services, and VPN failure.

### Out of scope for the MVP

- A compromised Fedora host when HAIBOX runs directly on it, or a compromised
  hypervisor when the optional VM is used.
- A malicious operator with root on the host.
- Kernel or container-runtime zero-days. Docker is not a hard security
  boundary; the optional VM or a dedicated server is the boundary.
- Legal authorization. The platform can encode a scope but cannot grant one.
- Physical access, evil-maid attacks, and firmware compromise.
- Denial of service against the host that requires host-level recovery.
- The AI broker, which is not implemented.
- A verified VPN gateway state gate (ADR-0018): a VPN-bound engagement cannot
  start unless the gateway's managed labels, running state, tunnel interface,
  default route, exit IP, and IPv6 route are observed through the runtime
  seam. This gates runner start only; it does not route runner traffic.
- Transparent VPN routing and kill-switch enforcement, which are not
  implemented yet; profile storage is being added under ADR-0007. The trusted
  `vpn-gateway` image definition exists (experimental, `haibox/vpn-gateway:0.1.0`)
  but its scan gate is red (114 HIGH, 0 CRITICAL), so no production gateway
  assurance is claimed.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Target networks and systems | Unauthorized traffic can damage third parties |
| Engagement credentials | Reuse could compromise the operator or client |
| Evidence and reports | Integrity and confidentiality of client findings |
| Audit log | Accountability and incident reconstruction |
| Host-only data directory | Contains all of the above |
| Host and Docker daemon | Root-equivalent control of every runner |
| Operator workstation | Holds SSH keys and, with the optional VM, the VM disk |
| Image build inputs | A compromised tool can attack targets or the VM |
| Custom-tools directory | Host-provided executables are available to every runner |

## 3. Actors

| Actor | Capability | Trust |
|---|---|---|
| Operator | Runs the CLI, is in the `docker` group | Trusted, but fallible |
| Engagement container | Runs untrusted tools and target-facing code | Untrusted |
| Target | May be malicious and may exploit the runner | Untrusted |
| AI model / agent (future) | Proposes and may execute tool commands | Untrusted |
| AI worker lane (future) | Second managed container, non-root, broker-only channel, no shared writable workspace | Untrusted, same as a runner |
| Image/tool supply chain | Provides binaries executed in the runner | Untrusted until pinned |
| Custom-tools files | Operator-provided scripts and data mounted into runners | Untrusted inside the runner; never executed on the host |
| Trusted VPN gateway | Optional dedicated container that owns a tunnel | Trusted with `NET_ADMIN` and `/dev/net/tun`; never a runner |
| Other engagement | Another client's container and data | Must be isolated |
| Fedora host | General-purpose workstation | Inside the boundary in direct mode |
| Hypervisor | Runs the optional VM | Trusted for the MVP |

## 4. Trust boundaries

```text
Direct mode (Fedora or dedicated server)
[ host ] --(docker)--> [ runner ] --(internal bridge)--> [ target network ]
    |
    +-- host-only data (secrets/evidence/audit)
    +-- Docker daemon (root-equivalent)

Optional high-assurance mode
[ Fedora host ] --(hypervisor)--> [ haibox VM ] --(docker)--> [ runner ]
```

1. **Host/VM**: in direct mode the host is inside the trust boundary; in the
   optional VM profile the VM is the primary containment boundary.
2. **Host/runner**: Docker namespaces, cgroups, capabilities, seccomp, and the
   read-only root filesystem.
3. **Runner/runner**: per-engagement internal networks and separate workspaces.
4. **Manual/AI**: separate containers, workspaces, identities, and a broker
   that never exposes the Docker socket.
5. **Runner/host data**: no mount of secrets, evidence, reports, or audit.
6. **Runner/target**: scope policy plus the operations network.
7. **Runner/custom tools**: one fixed read-only directory from the host, with digests and permissions checked before create. HAIBOX never installs or executes these files on the host (ADR-0019).

## 5. Threats and mitigations

### T1. Container escape to the host

**Scenario:** a target exploits a tool or the kernel and gains code execution in
the runner, then attempts to reach the Docker socket or host filesystem.

**Current mitigations:**
- no `--privileged`, no host PID/IPC/network, no devices;
- `--cap-drop ALL`, only `NET_RAW`/`NET_BIND_SERVICE` allowed;
- `no-new-privileges:true`, read-only root filesystem;
- non-root UID/GID;
- no Docker socket mount, no arbitrary host mounts;
- seccomp defaults are retained (no `--security-opt seccomp=unconfined`).

**Residual risk:** a kernel or runc escape is outside the container boundary.
In direct mode the host limits nothing further; the optional VM or a dedicated
server limits blast radius. That host must not hold unrelated credentials.

### T1b. Malicious or damaged custom tool

**Scenario:** an operator adds a script that behaves maliciously, or a tool file
changes after registration, and every runner mounts it.

**Current mitigations:** host-only management CLI; strict manifest with tool
name/path/digest; optional per-profile scope enforced by mounting only the
rendered copy of the visible tools, so a scoped-out tool's bytes never reach the
runner; regular files only, no symlinks; 64 MiB per-file cap; fixed read-only
mount at `/opt/haibox/custom-tools`; runner UID/GID readability check before
Docker create; a refusal to start when an initialized directory is invalid;
structural verification with fail-closed availability; audit entries for
add/remove/init; no setup-script execution on the host.

**Residual risk:** a trusted host user can replace a tool and update its digest.
The tool runs with the runner's existing privileges and network reach. HAIBOX
does not sandbox custom tools beyond the normal runner boundary, does not
execute them during CLI provisioning, and does not claim they are reviewed or
malware-free. Per-profile scope limits which runner sees a tool; it is not a
sandbox for the tool inside the runner that does see it.

### T2. Cross-engagement access

**Scenario:** engagement A reaches engagement B's container, workspace,
network, secrets, or evidence.

**Current mitigations:**
- one internal bridge per engagement, named `haibox-<id>-net`;
- Docker's embedded DNS only resolves names on the same network;
- managed-label checks refuse to operate on another engagement's resources;
- separate workspace, evidence, reports, secrets, and audit paths;
- engagement IDs validated before path construction.

**Residual risk:** the Docker daemon is shared. A runner with Docker access
would break this; runners never receive the socket. Host-level network policy
between bridges is not yet enforced, so a compromised host-level process could
bridge networks. The future nftables policy must default-deny inter-bridge
traffic.

### T3. Scope violation / unauthorized target traffic

**Scenario:** a tool scans an out-of-scope host, an IP inside an allowed CIDR
but on an excluded port, or a hostname that resolves outside scope.

**Current mitigations:**
- `ScopeMatcher` denies by default, never resolves hostnames, applies
  exclusions first, requires a port when `allowed_ports` is set, and treats a
  port-specific exclusion as covering a port-less target;
- the scope file is mounted read-only so the runner cannot rewrite it;
- scope checks are audited;
- the scope carries its authorisation (who, under which reference, for which
  window) and is bound by hash to the engagement snapshot and to the
  hash-chained audit log; a runner is refused when the file drifted, the
  snapshot does not match, the binding is missing, or the window is closed
  (ADR-0013);
- `run` refuses unambiguous out-of-scope target literals in argv (IPs, CIDRs,
  URLs, `address:port`) and exits 3; a named host with a port is checked and
  fails closed rather than being skipped; `--skip-scope-check` is an audited
  opt-out, and every command records its scope decision in the command log;
- the scope hash is re-checked after the exploit confirmation and before
  execution, so a scope edited between gate and exec does not inherit the
  earlier decision.

**Residual risk (high for the default profile):** the argv gate is advisory and
cannot see targets supplied through stdin, a config file, a wordlist, a bare
hostname, or a tool's own resolution logic. The matcher is not wired into
the network layer for the default `isolated` profile. A runner on `isolated`
cannot reach anything outside its bridge, so out-of-scope traffic is blocked
structurally; but the scope is not what blocks it, and the platform still cannot
express "these authorized external targets, and nothing else".

The `scoped` profile (ADR-0012) removes the runner's default route the same way
and adds a per-engagement nftables table: out-of-scope addresses and host-bound
traffic are dropped, the allowlist mirrors `ScopeMatcher` (per-entry ports and
the port allow-list included, so it is never wider than the matcher), and a
scope containing hostnames is refused at creation time rather than partly
enforced. Enforcement of that table on a real Docker endpoint is still
unverified: real `nft` evidence comes from `unshare -rn`
(ruleset load and read-back) and a packet-level probe in `unshare -rmn`, but
neither touches Docker. Do not describe out-of-scope traffic as network-enforced
on a real host until the negative integration tests run and Docker's own
`FORWARD` rules are proven unable to accept what the engagement table drops.

Since 2026-11-18 the scoped profile also has a controlled egress path
(ADR-0016): a scope-enforcing proxy in its own container, which the runner
reaches on the engagement network and which reaches the world through a
separate egress segment that no runner joins. The proxy applies the same
matcher as the CLI, refuses the loopback, link-local, and metadata ranges
whatever the scope says, and refuses an unauthorised destination before a
socket is opened. A hostname is resolved once, every resolved address is
validated, and the connection is pinned to a validated numeric address, so a
DNS answer cannot move an authorised name into a different network after the
decision; a resolved private or reserved address needs an explicit scope
entry, and the Docker host gateway is refused even when the scope names it.
This was exercised against a real Docker endpoint: an authorised private
target was reachable, a hostname for that target was refused until its
address was named explicitly, an unauthorised destination was refused with
`403`, the host gateway and the loopback were refused, and a client that
ignored the proxy variables had no egress at all. A scope edit restarts the
proxy, which drops existing tunnelled connections and refuses the removed
target afterwards (verified on the same endpoint). The residual risk moved
rather than disappeared: the egress path now exists, so the proxy is a
component that enforces the scope in userspace, and a tool that ignores the
proxy variables gets no egress (fail-closed, but not a guarantee). The
end-to-end scoped engagement — the proxy and a real runner together — has not
been run, because creating a scoped runner needs the host nftables policy and
therefore root.

### T4. DNS rebinding and name resolution

**Scenario:** an allowed hostname resolves to an out-of-scope address after the
check, or a tool uses DNS to reach a metadata service.

**Current mitigations:**
- the matcher never resolves names; IP targets only match IP/CIDR rules;
- the isolated bridge has no host address or external gateway, so external DNS
  fails (verified 2026-11-04);
- no host DNS configuration is mounted;
- the egress proxy resolves an authorised hostname once, validates **every**
  answer against the blocked ranges and the scope exclusions, requires an
  explicit scope entry for a resolved private or reserved address, and
  connects to a validated numeric address. The name is never resolved again,
  so a second lookup (classic rebinding) cannot change the destination, and a
  single blocked answer refuses the whole name. IPv4-mapped IPv6 answers are
  folded before the check (unit tests, and a real Docker endpoint).

**Residual risk:** Docker's embedded DNS at `127.0.0.11` resolves container
names on the same network; this is intended. A hostname entry authorises the
public addresses that name resolves to; internal targets must be named as
addresses or CIDRs as well. If a future VPN gateway provides DNS, it must
resolve through the policy, not around it.

### T5. Host service access

**Scenario:** a runner reaches the Docker API, SSH, libvirt, the host's package
mirror, or another host service through the bridge gateway or a published port.

**Current mitigations:**
- `--internal` network with both gateway modes set to `isolated`, so the host
  has no address on the engagement bridge;
- no published ports, no host network;
- no Docker socket mount;
- the CLI does not publish ports;
- HAIBOX refuses to reuse a network that lacks the isolated profile or still
  reports a host gateway.

**Residual risk:** the isolated profile removes the host-gateway path on
Docker 28+, but it is not a substitute for a host firewall, and it does not
scope allowed lab targets. The legacy `internal` profile was removed
(ADR-0009); requesting it fails validation. The host should still default-deny
inbound traffic from Docker bridges to host services.

The `scoped` profile adds a per-engagement nftables table (`inet haibox-<id>`)
with an `input` chain that drops host-bound traffic from the engagement bridge,
which is the layer the `forward`-only prototype was missing (ADR-0012). That
policy has only been verified at unit level with a scripted runner: `nft`
requires root, so it has not been exercised on a real endpoint, and Docker's own
`FORWARD` rules for the same bridge are not yet proven unable to accept traffic
the table drops. Do not treat the bridge gateway, link-local addresses, or the
Docker API socket as tested until the negative integration tests exist.

### T6. IPv6 bypass

**Scenario:** a tool reaches a target over IPv6 while the operator only
considered IPv4, or uses IPv6 to reach a host service.

**Current mitigations:** Docker IPv6 is off by default and the spec never
enables it; the engagement network is IPv4-only in the MVP.

**Residual risk:** the host may have IPv6 connectivity. The nftables policy
must default-drop IPv6 from runner bridges and the operations network unless an
engagement explicitly requires it. This is not implemented.

### T7. Redirects and route changes

**Scenario:** an ICMP redirect or a malicious router changes the runner's path
to an out-of-scope network.

**Current mitigations:** runners lack `NET_ADMIN`, so they cannot change routes
or firewall rules. The only route is the bridge subnet.

**Residual risk:** the host's forwarding and ICMP settings are not yet
hardened. Disable ICMP redirect acceptance and sending on the host; do not
enable IP forwarding between runner bridges and the management network.

### T8. VPN disconnection

**Scenario:** an engagement uses a VPN to reach an external target; the tunnel
drops and traffic falls back to the clear net.

**Current mitigations:** none; transparent routing and the kill switch are not
implemented. Profile storage is being added, but a profile does not change
runner routing.

**Required design:** the runner's only route is a gateway container/namespace
that owns the tunnel. The gateway installs a kill switch: when the tunnel is
down, the runner network has no route and DNS fails closed. The gateway must
not be reachable from the runner except as a router, and it must not expose the
host's management network. Test tunnel drop, reconnection, and DNS leakage.

**Note (ADR-0012):** "the runner's only route is the gateway container" is not
achievable with Docker bridge routing. The IPAM gateway address belongs to the
host bridge and a container cannot take it, and an `--internal` network gives
the runner no default route at all. The VPN routing work must therefore find a
path that Docker permits (for example TPROXY into a gateway) rather than assume
the gateway can be the next hop.

### T9. Secrets disclosure

**Scenario:** a secret is printed in logs, written to the workspace, mounted
into a runner, or exposed through process arguments.

**Current mitigations:**
- secrets live in a host-only mode-0600 file;
- the CLI never prints secret values;
- audit redaction covers password/token/authorization/URL-userinfo patterns;
  one flag-name list drives both argv and text redaction, a flag with a
  separate value (`--password hunter2`) is redacted positionally, and an
  inline value is redacted whole; `-u`/`-U`/`--user`/`--username`/`--login`
  and their inline forms are included because curl and netexec put a password
  in the *user* value;
- transcripts are opt-in and read through a no-follow descriptor; the redacted
  bytes are stored as evidence and the workspace copy is removed, so the only
  surviving copy is host-side and never rewritten in place;
- secrets are not in `RuntimeSettings.environment` unless a profile explicitly
  adds an environment variable (profiles cannot read the secret store).

**Residual risk:** plaintext at rest; the operator account can read the file;
a command that takes a secret on its command line can leak it to the process
table or shell history. Redaction is pattern-based: a bespoke token format or
a short flag not in the shared list can survive a command log or a transcript,
so a transcript must be treated as potentially sensitive even after
redaction. In particular `-p` is deliberately not redacted because it means
"port" in nmap, ssh, and nc, so `netexec ... -p <password>` still leaks. A
separate trusted identity and a broker-mediated secret injection path are
planned (ADR-0002).

### T10. Evidence tampering or loss

**Scenario:** a runner or a host user modifies evidence, replaces a file with a
symlink, or deletes the manifest.

**Current mitigations:**
- evidence is copied out of the workspace into a host-only directory;
- SHA-256 manifests, files mode 0400, manifest mode 0600;
- a source is opened by walking its path with `openat`/`O_NOFOLLOW` and checked
  with `fstat`, so a symlinked component anywhere in the path and a planted FIFO
  cannot redirect or block the host, and the copy is made from that descriptor;
- verification re-hashes files and detects writable files and symlinks;
- copying uses a temporary file and `os.replace`, avoiding a TOCTOU window, and
  a failed commit removes the stored file rather than leaving it unindexed;
- every executed command is recorded in a hash-chained command log whose
  entries are referenced by hash from the audit chain, so a file can be tied to
  the command that produced it (ADR-0013);
- evidence can reference its producing command, and the report marks a
  reference that no longer resolves instead of hiding it;
- pruning evidence is a dry run by default; the candidate set (id, hash, size)
  is audited before anything is unlinked and the deletion is audited after, so
  cleanup leaves a trace even if it is interrupted (ADR-0014);
- usage measurement does not follow links, so a link planted in the workspace
  cannot inflate usage or make the tool disclose whether a host path exists.

**Residual risk:** a host user with write access can rewrite both the file and
the manifest. This is tamper-evident, not tamper-proof. Off-VM, append-only
backup is required for real assurance.

### T11. Audit tampering

**Scenario:** an attacker edits or deletes audit entries to hide activity.

**Current mitigations:** hash chain, mode 0600, `O_NOFOLLOW`, sequence
validation, redaction before storage. The command log is a second chain, and
`audit verify --engagement` requires each command entry to be referenced
exactly once by the audit chain and each reference to resolve, so editing one
side breaks a link the other detects. The scope binding verifies the chain
before using a recorded hash, so an appended entry cannot relocate the
authority the permission to run rests on. Importing an archive re-attests the
restored scope only when the archived chain itself recorded that scope hash for
that engagement, so a snapshot and its scope file edited together cannot become
a runnable engagement just because they are internally consistent.

**Current mitigations (2026-11-17):** the `haibox-vault` identity can own the
audit chains and the secret stores, so a process running as the operator
account cannot rewrite them; the append-only off-VM sink receives a copy of
every entry and of every evidence artifact, and a failed copy fails the
command that triggered it.

**Residual risk:** a host user in the vault identity can still rewrite the
local chain. The log is not signed, and the sink copy is not proof against an
operator who controls both ends. An archive can still be rebuilt into a
self-consistent but fabricated history: the import attestation catches an
inconsistent archive, not a forged one.

### T12. Supply-chain compromise

**Scenario:** a base image, Go module, PyPI package, or nuclei template is
replaced with malicious content.

**Current mitigations:**
- base image digest pinned in the manifest and Dockerfile;
- tool versions pinned;
- Debian snapshot date pinned;
- nuclei templates pinned to a commit;
- image labels record the tool digest;
- optional trivy/grype scan;
- `haibox image inventory` records what the manifest declares, and a weekly
  workflow can compare a fresh scan against a committed baseline (ADR-0015).

**Residual risk:** no signature verification, no SBOM attestation, no
reproducible-build proof. Go module and PyPI installs still fetch from the
network at build time. The build must run in the intended deployment
environment, and the resulting image must be verified and scanned before use.
A compromised upstream at the pinned version is still possible.

### T13. Resource exhaustion

**Scenario:** a tool forks until the host is unusable, fills the disk, or
exhausts memory.

**Current mitigations:** CPU, memory, and PID limits; log rotation; tmpfs size
limits. Workspace usage is reported by `haibox container stats`, and
`engagement usage` measures the host-side footprint.

**Residual risk:** **there is no enforced workspace quota.** The workspace is
an independently bind-mounted host directory, so the daemon's writable-layer
`--storage-opt size=` does not bound it, and a start-time size check is
bypassed by writing afterwards. A requested `--workspace-quota` is therefore
refused instead of being presented as a limit; strict enforcement (a
filesystem project quota on a dedicated volume) needs root and is an open
release blocker. Until it ships, a runner can fill the host disk up to the
host's own free space.

The optional health probe is in-container only: Docker runs it with
`/bin/sh -c` as the runner user, inside the same namespaces and the read-only
root. It cannot reach the host or gain a capability, but a wasteful probe adds
its own CPU cost to the limits above.

### T14. AI prompt injection / tool abuse (deferred)

**Scenario:** target content instructs an AI agent to run an out-of-scope
command, read a secret, or exfiltrate data.

**Current mitigations:** no live AI lane exists. The broker enforcement core
and local socket are implemented and unit-verified (ADR-0020): the ceiling can
never be `exploit`, mutating operations are refused at policy construction,
and a request above the ceiling or outside the allowlist is refused before
anything is forwarded. The socket accepts only the owning OS user and has no
generic command passthrough. The model adapter and the AI runner image are not
built, so no model can reach a runner today.

**Required design:** the AI never receives the Docker socket; it calls a broker
with an allowlisted operation set; the broker enforces scope and resource
policy independently of the model; tool output is treated as untrusted data;
secrets are not in the AI context; the AI runner has its own workspace and
network. The manual lane must remain fully functional without the broker.

**Design recorded 2026-12-01 (ADR-0021), still unimplemented.** The lane is
specified as a second `ContainerSpec` built by the same validated
`from_engagement()` path with role `ai-worker`, so it inherits every runner
invariant rather than adding a weaker one. It carries a distinct role label so
an action can be attributed to a lane. It communicates only over the ADR-0020
Unix socket with its own token: no HTTP service, no JWT, no web UI, no Docker
socket. It does **not** share a writable workspace with the manual lane;
findings cross through a broker operation that records actor, task id, scope
decision, and digest, because a shared writable mount would be an unaudited
path into the human's evidence. Tool surface starts with no MCP, no browser, and
no shell, and MCP is deferred behind its own threat analysis. Because `scoped`
still has no external egress, the first AI milestone is restricted to
`isolated` and `none`; reaching authorized external targets is blocked, not
assumed.

**Residual risk:** attribution is only as strong as the label and the broker
token. A model that leaks its token leaks its own allowlisted authority until
rotation (ADR-0020 has no per-request signing or expiry). Prompt injection is
reduced, not eliminated: the broker bounds *what* the AI can ask for, not
*whether* it was tricked into asking. Nothing in this design has been built or
tested, so it is a claim about structure, not about behaviour.

### T15. Operator error

**Scenario:** the operator uses the wrong engagement, publishes a port,
overrides the context, or runs against an unintended endpoint.

**Current mitigations:**
- explicit engagement resolution and a current pointer;
- managed labels and confirmation prompts;
- `doctor` checks the endpoint policy, and `preflight` aggregates the endpoint,
  scope binding and window, both hash chains, the stores, the image, and disk
  space into one exit code;
- `up` reuses the same validated paths instead of adding a shortcut;
- the README and host review state the trust boundary and residual risk;
- no automation changes the daemon, firewall, or unrelated workloads.

**Residual risk:** the operator can still pass `--force`, edit configuration,
or run Docker manually. The platform cannot prevent a determined operator from
weakening its own isolation.

## 6. Attack scenarios and expected outcome

| # | Scenario | Expected outcome today | After planned work |
|---|---|---|---|
| 1 | Runner scans `10.0.0.0/8` | Possible on `isolated` (no route, so it fails, but the scope is not what blocks it); on `scoped`, dropped at the network layer in unit tests only | Denied except scope, verified on a real endpoint |
| 2 | Runner curls the Docker socket | Fails; not mounted | Fails |
| 3 | Runner reads another engagement's workspace | Fails; not mounted, separate path | Fails |
| 4 | Runner resolves `metadata.google.internal` | Fails; no external DNS/gateway | Fails |
| 5 | Runner reaches the bridge gateway | Fails under the default `isolated` profile (no host address on the bridge, re-verified 2026-11-08); reachable under legacy `internal` | Host firewall denies or no host bridge |
| 6 | Runner uses IPv6 to bypass scope | No global IPv6 in the 2026-11-04 probe; policy still not enforced | IPv6 default-deny |
| 7 | VPN drops mid-engagement | N/A; no VPN routing | Kill switch, no fallback |
| 8 | Target compromises the runner | Contained by the container; host risk in direct mode | Same, plus network policy |
| 9 | Host user edits evidence | Detected by hash, not prevented | Separate identity + off-host backup |
| 10 | Malicious image build input | Possible; pins reduce, do not eliminate | Signing/SBOM + isolated builder |

## 7. Security verification checklist

Run these against the intended Docker endpoint after the first build. Each item
must have a recorded result before the platform is used on a real engagement.

- [ ] `docker inspect` shows `Privileged=false`, `ReadonlyRootfs=true`,
      `CapDrop=["ALL"]`, no `Binds`, no `PortBindings`, no `Devices`.
- [ ] `id -u` in the runner is non-zero and matches the engagement.
- [ ] `/etc/haibox/scope.json` is read-only; `/workspace` is writable.
- [ ] `/evidence`, `/reports`, and `secrets.json` are absent.
- [x] `ip route` in the runner has no default route. (2026-11-04)
- [x] External DNS resolution fails. (2026-11-04)
- [x] The link-local metadata address is unreachable. (2026-11-04)
- [x] The bridge gateway is unreachable under the `isolated` profile.
      (2026-11-08: host SSH, PostgreSQL, host bridges, LAN, public IPs, DNS,
      and HTTP all failed.) The legacy `internal` profile was removed; see
      ADR-0009 and `docs/host-docker-review.md`.
- [ ] A second engagement cannot resolve or reach the first.
- [ ] A `scoped` runner cannot reach an out-of-scope address, and cannot reach
      the host, when a tool ignores the scope file. **Not run:** `nft` requires
      root, so this needs a root-capable Docker host. The unit tests cover rule
      compilation, the `input`/`forward` shape, verification, and the refusal
      paths, not packet flow. The same run must also prove Docker's own
      `FORWARD`/`MASQUERADE` rules cannot accept traffic the engagement table
      drops (ADR-0012).
- [ ] A `scoped` network reported by `docker network inspect` is `internal`,
      has both gateway modes `isolated`, and has no host gateway address;
      otherwise container creation is refused. (Unit-tested; not yet observed
      on a real endpoint.)
- [x] IPv6 is absent or denied on the tested host. (2026-11-04; no global IPv6
      address; network-level IPv6 policy is still M2.)
- [ ] Container removal and network removal require the managed label.
- [ ] The Docker `default` context is refused.
- [ ] Evidence verification detects a modified file, a symlink, and a missing
      file.
- [ ] Audit verification detects an edited entry and a deleted entry.
- [ ] Secrets never appear in CLI output or audit logs.
- [x] `haibox image verify` passes for `web-security`, `core`,
      `network-security`, `ad-security`, and `osint`. (2026-11-09)
- [ ] `trivy image` (or grype) reports no unaccepted HIGH/CRITICAL findings.
      Web Security is still open at 165 findings; the other images have not
      been scanned yet.
- [ ] GUI session (ADR-0011): the runtime refuses an engagement
      that is not `isolated`, has a non-empty scope, has scope metadata that
      differs from the canonical scope file, or is attached to a network other
      than the engagement network; a session is never replaced before the
      previous server is confirmed terminated; a foreign Xpra server on the
      same display is never signalled; the socket is mode 0600 inside a
      mode-0700 directory. (The GUI is not an enabled product feature.)

## 8. Incident response

1. Stop the engagement container (`haibox container stop`).
2. Snapshot the host or VM before changing anything.
3. Export the platform and engagement audit logs; verify the chain.
4. Preserve the workspace and evidence directories read-only.
5. Do not run cleanup commands that could destroy the container or network
   until the snapshot exists.
6. If the host may be compromised, rebuild it from a known-good image or
   snapshot; do not reuse credentials stored in it.
7. Rotate any secret that was present on the compromised host.
