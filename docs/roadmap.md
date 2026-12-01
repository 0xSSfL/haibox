# Roadmap

The roadmap is ordered by security dependency, not by feature visibility. A
later milestone may not weaken an earlier invariant.

## M0 — Source foundation (complete)

**Goal:** a coherent, reviewable source tree with a local test baseline.

Delivered:

- package layout, `pyproject.toml`, entry point `haibox`;
- Typer CLI with config, engagement, container, execution, image, scope,
  evidence, secret, audit, and VPN commands;
- strict Pydantic models and built-in profiles;
- `ContainerRuntime` protocol and Docker CLI adapter;
- deny-by-default `ContainerSpec` with post-create verification;
- scope matcher with fail-closed port behaviour;
- host-only evidence, secret, and hash-chained audit stores;
- Web Security image definition and pinned manifest;
- unit tests with a fake runtime; opt-in integration test;
- architecture, threat model, ADRs, and host review;
- `uv sync --extra dev`, `pytest`, `ruff`, and `mypy` passing on Fedora.

**Not yet done:**

- no project image has been built;
- the Web Security image has not been verified or scanned.

**Exit criteria:** met: the unit suite, lint, and type checks pass locally.

## M1 — First runtime validation (complete, gate open)

**Goal:** prove the source works against a real Docker endpoint.

- [x] create the client-side `haibox` Docker context;
- [x] run `haibox version`, `init`, and `doctor`;
- [x] build and verify `web-security` (Debian 13, 2026-11-08);
- [x] run the opt-in Docker smoke test with an existing image;
- [x] default engagement networks to Docker's `isolated` gateway mode and
      verify host-service, LAN, internet, DNS, and metadata denial;
- [x] remove the legacy `internal` network profile (ADR-0009);
- [x] add an opt-in integration test that makes real connection attempts;
- [x] record the security checklist results;
- [x] add a dependency-aware image catalog (`core`, `network-security`,
      `web-security`, `ad-security`, `osint`, `full`);
- [x] add the full CLI/TUI/colour/JSON/confirmation surface;
- [x] build and scan every catalog image variant (`core`, `network-security`,
      `web-security`, `ad-security`, `osint`, `full`);
- [ ] make the Trivy HIGH/CRITICAL scan gate green (blocked on upstream Debian fixes; the 2026-11-13 Go-tool rebuild removed the 80 Go findings from `web-security`, including its three CRITICAL ones, and the 2026-11-17 rebuild propagated the rebuilt tools to `osint` and `full` and removed the Debian CRITICAL findings and the two HIGH Cargo findings — the MEDIUM and UNKNOWN Go findings remain and are tracked separately — and none of the remaining HIGH advisories has a fix in the trixie-security snapshot the catalog pins);
- [ ] optionally repeat on the KVM VM or dedicated server.

**Exit criteria:** met for runtime verification; image digest and scan reports
are recorded in [`docs/image-catalog.md`](image-catalog.md),
[`docs/image-validation.md`](image-validation.md), and
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md); the
top-level `README.md` links to the same evidence.
Dependency remediation remains tracked as an ongoing gate blocker.

Status on 2026-11-17: build, `image verify`, both integration tests, the network
probe, the suppression-scope check, the CLI/TUI smoke tests, and the Trivy
vulnerability baselines for all six catalog images (`core`, `network-security`,
`web-security`, `ad-security`, `osint`, `full`) are recorded. `haibox image scan`
fails the release gate on dependency findings (the Debian 13 base packages; the
Go tool findings resolved in the 2026-11-13 rebuild). All reports and digests
are recorded in
[`docs/image-validation.md`](image-validation.md) and
[`docs/vulnerability-risk-register.md`](vulnerability-risk-register.md). M1
verification tasks are complete; the remaining scan gate blocker is dependency
remediation in the Debian base packages. The Go tool releases are no longer
gate-counting: the newer upstream releases that would clear the remaining Go
advisories are recorded as follow-ups, not as a gate blocker.

Trivy reports no CRITICAL finding in any catalog image; Grype's severity
mapping rates the same Debian OS advisories Critical (28 matches per image),
which is a difference in severity mapping over the same Debian base, not
new exposure. The four groups that carried the Trivy CRITICAL findings were
resolved by rebuilding, not by suppressing the advisories:

- `CVE-2026-118264` in `github.com/labstack/echo/v4` inside `dalfox`
  (`v4.15.2`, fixed `4.16.1`) — **resolved in `web-security` by the 2026-11-13
  Go-tool rebuild**, and in `osint` and `full` by their 2026-11-17 rebuild,
  which inherited the rebuilt tools from `web-security`;
- `CVE-2026-33815` and `CVE-2026-33816` in `github.com/jackc/pgx/v5` inside
  `katana` (`v5.7.2`, fixed `5.9.0`) — same status as the entry above;
- `CVE-2019-16224`, `CVE-2019-16225`, and `CVE-2019-16227` in Debian `liblmdb0`
  (pulled into `network-security` by `knot-dnsutils` and into `ad-security` by
  `samba-common-bin` and `smbclient`, inherited by `full`) — **resolved on
  2026-11-17** by
  replacing `knot-dnsutils` with `ldnsutils` and removing
  `samba-common-bin`/`smbclient`; the five 2019 upstream LMDB advisories have
  no fixed version in trixie, sid, or forky, so the package chain had to go;
- `CVE-2026-6653` in Debian `libxml2` (pulled into `ad-security` by
  `smbclient`, inherited by `full`) — **resolved on 2026-11-17** with the same
  removal; the fix exists only in sid and forky.

The remaining HIGH findings are all Debian OS packages in the shared base
(`python3.13`, `util-linux`, `libexpat1`, `libsqlite3-0`, `curl`,
`libpcap0.8t64`, `libacl1`, `libkrb5-3` and the rest of the Kerberos stack),
which every catalog image inherits, plus the packages each variant adds. The
Debian security tracker lists each of them as open in the trixie-security
snapshot the catalog pins: 24 or 25 of the 41–43 distinct advisories per
image are fixed only in sid or forky, which the catalog does not build from,
and the remaining 17 or 18 have no applicable fix. The pinned
`debian:13-slim` base alone carried 49 HIGH findings in the 2026-11-09 scan,
and only two of them (`apt` CVE-2026-109518 and `zlib` CVE-2026-85091) had a
trixie fix; the 2026-11-13 build already carried both fixed versions
(`apt` 3.0.4, `zlib1g` 1:1.3.dfsg+really1.3.1-1+deb13u1), and the 2026-11-17
rebuild inherited them. Per-image counts
are in [`image-catalog.md`](image-catalog.md); they are analysed in
[`vulnerability-risk-register.md`](vulnerability-risk-register.md) and are not
suppressed.

Two rebuilds cleared the Trivy CRITICAL findings. The 2026-11-13 Go-tool
rebuild removed the three Go CRITICAL groups that the 2026-11-09 baseline
carried (`labstack/echo/v4` in `dalfox`, `jackc/pgx/v5` in `katana`) from
`web-security`; `osint` and `full` inherited the rebuilt tools when they were
rebuilt on 2026-11-17. The 2026-11-17 package-removal rebuild removed the
Debian CRITICAL groups (`liblmdb0` and `libxml2`) together with the last
language-package findings at HIGH/CRITICAL (the `dirsearch` native Rust tree,
which could never be built in the image).
The MEDIUM and UNKNOWN Go findings remain and are tracked in the risk
register; they do not count towards the gate. The six catalog images now
report 144, 146, 145, 214, 145, and 217 HIGH findings with 0 Trivy CRITICAL
each, all Debian packages; Grype's severity mapping still rates the same
Debian advisories Critical (28 matches per image).

## M2 — Scope enforcement and trusted storage (current)

**Goal:** turn the advisory scope into an enforced policy and separate the
vault identity.

Host-service isolation is now the default network profile: the isolated gateway
profile removes the host address from the engagement bridge, and ADR-0009
removed the legacy `internal` profile. M2 adds scope-aware control over the
authorized lab-target path (ADR-0010 `scoped` connectivity profile) and
hardens trusted storage.

- [x] implement a per-engagement nftables policy engine (`inet haibox-<id>`) with
      stateful forward filtering, fail-closed drop policy, and clean teardown;
- [x] wire the scope file into the policy (IPv4/IPv6 CIDR/address allowlist,
      exclusions with strict precedence over allowlist, port-specific rules);
      *Corrected (2026-11-17):* per-entry ports and the port allow-list are now
      compiled exactly the way `ScopeMatcher` decides them, so the network layer
      is never wider than the advisory matcher (an entry port narrows the accept,
      and an entry port the port allow-list excludes emits no accept). A hostname
      allowlist or exclusion is refused (`ScopeError`) instead of being rendered
      as a comment where a rule belongs.
- [x] default-deny out-of-scope traffic, cloud metadata (`169.254.169.254`),
      loopback (`127.0.0.0/8`, `::1`), and link-local ranges;
- [x] unit test ruleset compilation, dual-stack CIDRs, exclusion precedence, and
      the `apply`/`remove` lifecycle with `CommandRunner`;
- [x] wire policy generation and enforcement into the runtime network creation
      and cleanup paths;
      *Hardened (2026-11-10):* `DockerCli.create_container` applies the policy
      for the `scoped` profile and `network_remove` removes it before deleting
      the network. Re-applying the ruleset flushes and replaces it, a missing
      bridge aborts container creation, cleanup errors propagate, and the
      profile comes from the engagement snapshot instead of the global
      `network.profile` setting. Unit-tested with the scripted runner; no
      negative integration test yet.
      *Hardened (2026-11-17):* the scope is classified fail-closed before the
      network is created, so an unenforceable scope aborts with no network, no
      policy and no container; verification now parses the read-back listing per
      chain and checks each chain's hook, priority and own policy, the protected
      drops, the allowlist by address *and* port, the exclusion ordering, the
      bypass/reply/same-bridge rules, and rejects any accept rule the scope does
      not authorize. 13 negative regression tests fail against the pre-fix
      source.
- [x] implement the `scoped` connectivity profile (ADR-0010, ADR-0012);
      *Implemented (2026-11-16):* a `scoped` runner network is created with
      `--internal` plus Docker's `isolated` gateway mode, so the host has no
      address on the bridge and the runner has **no default route**. Out-of-scope
      traffic therefore has no path off the engagement's L2 segment. A scoped
      runner is refused unless the network really has that shape and the
      engagement's nftables table is applied and verified. There is **no** policy
      gateway container: disposable-container tests proved a container can never
      be the IPAM gateway (`--gateway` belongs to the host bridge;
      `--internal` leaves no default route at all), so the gateway-as-router
      design is not implementable with Docker bridge networking (ADR-0012).
      **`scoped` originally provided no external egress at all** — it was
      strictly more restrictive than the scope file, never less. ADR-0016 later
      added a scope-enforcing proxy for tools that honour the proxy variables;
      a tool that ignores them still has no route and therefore no egress.
      *Evidence added (2026-11-17):* the generated rulesets load in a real kernel
      under `unshare -rn nft -f` and pass read-back verification, and the
      host-bound block was demonstrated at packet level inside `unshare -rmn`.
      Neither touches a Docker network.
- [x] provide controlled external egress for the `scoped` profile.
      *Designed (2026-11-17, ADR-0016) and implemented (2026-11-18):* TPROXY cannot
      work — ADR-0012 proved the runner's packet to an external address never
      leaves the bridge, and the runner may not add a route because all
      capabilities are dropped. The direction is a **scope-enforcing proxy**: the
      runner keeps no route and no capability, gains `HTTP_PROXY`/`HTTPS_PROXY`
      with an empty `NO_PROXY`, and the proxy refuses every destination the
      scope does not authorise (same matcher, exclusions win) plus the
      loopback, link-local, and metadata ranges whatever the scope says.
      *Implemented:* the proxy runs in its own container. It joins the internal
      engagement network the runner is on and, second, an *egress segment* — a
      plain bridge with a default route that no runner ever joins, so it is the
      only path off the host a scoped runner can use. The proxy is not
      privileged (no capabilities, no devices, no published port, read-only
      root filesystem, two read-only mounts: the scope file and the platform
      package) and runs from `haibox/core`, which has Python and nothing else.
      The matcher it uses is the platform's own (`haibox.matching`, free of the
      platform's data model), so the proxy enforces exactly the rules the CLI
      shows; a test asserts the two agree on every decision.
      `engagement init --network scoped --egress-proxy` records the choice, and
      the CLI creates and starts the proxy before the runner and removes it
      with the engagement.
      *Evidence (real Docker endpoint, `haibox` context):* an authorised
      private target was reachable through the proxy, a hostname for that
      target was refused until the scope named its address explicitly, a
      destination the scope did not name was refused with `403`, the Docker
      host gateway and the loopback were refused, and a client that ignored
      the proxy variables had no egress at all. A second test tightened the
      scope, restarted the proxy, and verified that an established tunnel was
      dropped and the removed target refused afterwards
      (`tests/integration/test_egress_proxy.py`).
      *Capability limit:* the proxy is HTTP/CONNECT-only. No SOCKS, no UDP, no
      raw TCP and no ICMP, so even a cooperative `nmap -sU`/`-sS`, `netexec`,
      or `impacket` workflow cannot use it. Tools that ignore the proxy
      variables get no egress. This is a capability gap, not a leak; a tool
      that honours the variables still cannot reach anything outside scope.
      *Hardened (2026-11-18):* every resolved address is validated and the
      connection is pinned to a validated numeric address (DNS rebinding), a
      resolved private/reserved address needs an explicit scope entry, the
      egress-segment gateway is refused even when scoped, request heads are
      bounded, and `haibox scope edit` restarts the proxy so a tightened
      scope cannot stay unenforced.
      **Still open:** the end-to-end scoped engagement — the proxy and a real
      runner together — could not be exercised here, because creating a scoped
      runner applies the host nftables policy, which needs root.
- [~] add negative integration tests proving a runner cannot bypass scope even
      when a tool ignores the scope file.
      *Added (2026-11-17):* `tests/integration/test_scope_enforcement.py` loads
      the generated scoped ruleset into a **real kernel** in a private
      user/network namespace (`unshare -rn nft -f`) and verifies the read-back
      against the policy that produced it — that runs here and passes. The
      Docker-level negatives (a runner that ignores the scope file cannot reach
      an unauthorised address; the runner has no default route) are written and
      **skip on a host that cannot apply nftables**, because the policy loads
      only as root. They have not run against a real Docker endpoint yet, and
      Docker's own `FORWARD`/`MASQUERADE` rules are still not proven unable to
      accept what the engagement table drops.
      *Added (2026-11-18):* the egress path has its own Docker-level negatives,
      and they **do** run against a real endpoint: a client on the internal
      engagement network reached an unauthorised address only through the proxy,
      which refused it; the loopback was refused; and a client that ignored the
      proxy variables had no route at all
      (`tests/integration/test_egress_proxy.py`).
- [x] create a separate `haibox-vault` identity for secrets and audit (ADR-0002,
      ADR-0013);
      *Implemented:* the identity is a numeric uid/gid, because HAIBOX does not
      manage host accounts and creating one needs root. `haibox vault
      status|init|migrate` provisions it, reports what is missing, and moves the
      legacy secrets and audit chains into the vault after a byte-for-byte
      verification. With the identity configured the store and the chains live
      outside the engagement directory, and every read and write checks the
      ownership and the mode; a mis-provisioned vault fails closed.
- [x] add an append-only off-VM audit/evidence sink;
      *Implemented:* `sink.path` points at another host or volume. Audit entries
      are appended to the sink copy of the chain, evidence artifacts are copied
      read-only, an existing entry is never overwritten, and a failed copy
      fails the command that triggered it. The sink copy is the same hash
      chain, so it verifies on its own.
      *Recovery (2026-11-18):* every append is checked against the sink tail, so
      a sink that missed an entry refuses later writes instead of growing a
      broken chain; duplicate delivery is idempotent; `haibox audit
      sink-status` reports per-chain sync state and `haibox audit
      sink-reconcile` appends only the missing suffix, refusing a divergent,
      ahead, or corrupt sink. A torn trailing line is reported, never ignored.
      Engagement destruction now goes through the same vault- and sink-aware
      writer for both chains.
- [ ] add workspace disk quotas (XFS project quotas or Docker storage-opt).
      **Not implemented — release blocker.** The workspace is an independently
      bind-mounted host directory, so Docker's `--storage-opt size=` (which
      bounds the writable layer) does not bound it, and the runner's root
      filesystem is read-only besides. A start-time size check is not
      enforcement either: the runner can write after the check. A requested
      `--workspace-quota` is refused with an explicit error, and no
      `--storage-opt` is emitted. The acceptable implementation is a filesystem
      project quota (XFS/ext4 on a dedicated volume) or a per-engagement
      filesystem, both of which need root and a host provisioning step, so they
      belong in a separately reviewed change. Until then a runner can fill the
      host disk up to the host's free space.
      These need a root-capable Docker host: the policy loads only as root, and
- [x] bind the scope lifecycle to the audit chain (ADR-0013);
      *Delivered 2026-11-17:* the scope carries `authorized_by`,
      is frozen into the engagement snapshot and recorded in the hash-chained
      expired scope. `scope binding` reports the state and `scope bind` is the
      explicit re-attestation path. Unit-tested; not exercised on a real
- [x] record every executed command in a hash-chained log (ADR-0013);
      *Delivered 2026-11-17:* `commands.jsonl` holds the redacted argv, action
      by hash from the audit chain, and `audit verify --engagement` checks both
      chains and every link.
- [x] declare an action class per command, with `exploit` gated (ADR-0013);
      *Delivered 2026-11-17:* this is the primitive M4's broker must be held to;
      it is recorded, not merely prompted.
- [x] check unambiguous argv targets against the scope before a command runs;
      *Delivered 2026-11-17:* advisory by design (hostnames, stdin, config
      files, and a tool's own resolution are out of reach); `--check-only`
      evaluates the gate, `--skip-scope-check` is an audited opt-out. The
      network layer remains the enforcement layer.
- [x] measure workspace usage and prune evidence with an audit trail;
      *Delivered 2026-11-17:* `engagement usage` measures each area and can fail
      over a limit; `evidence prune` is a dry run unless `--apply`, and every
      deletion is audited with id, hash, and size.

**Exit criteria:** the threat-model checklist passes with enforcement enabled;
a runner cannot reach an out-of-scope address even when the tool ignores the
scope file.

## M3 — Manual lane hardening

**Goal:** a comfortable, auditable manual workflow.

- [x] scope validation and editing (`haibox scope validate|diff|edit`);
      *Delivered:* entries are compiled before a write, duplicates and
      exclusion shadowing are reported, `edit` refuses an invalid file and
      keeps the old scope, and `diff` exits 1 on any difference so it can gate
      a review.
- [x] engagement export/import with a verified archive format;
      *Delivered:* tar.gz with a per-member SHA-256 manifest and the audit-chain
      head; import verifies manifest version, checksums, and chain before
      writing, rejects traversal members and symlinks, refuses an existing id
      without `--force`, and excludes secrets unless `--with-secrets`.
- [x] report scaffolding with Markdown/PDF synthesis;
      *Delivered:* a Markdown scaffold from the frozen snapshot, evidence
      manifest, and audit-chain state; `pdf` is optional and needs `pandoc`.
      Findings, timeline, and recommendations are explicit empty sections.
- [x] evidence tagging, checksum verification, and search;
      *Delivered:* tags are stored, filterable, and searchable with notes and
      names; `--contents` also scans the stored bytes. There is no index: a
      content scan reads the files, capped per file, and skips binaries.
- [x] container health checks, uptime, and resource sampling;
      *Delivered:* an opt-in `Healthcheck` in `ContainerSpec` (command, interval,
      timeout, retries, start period) emitted as `--health-*` flags, frozen into
      the engagement, and re-verified from `docker inspect`; the probe runs
      inside the runner as the runner user. Plus one read-only `docker stats`
      sample and uptime from `State.StartedAt`.
- [x] findings store and a report that is traceable end to end (ADR-0014);
      *Delivered 2026-11-17:* `report finding add|list|status|rm` records
      severity, status, evidence ids, and the producing command; the report
      sorts findings by severity, marks a reference that no longer resolves,
      and derives a capped timeline from recorded timestamps only. Rendering is
      deterministic for fixed input.
- [x] opt-in, redacted session transcripts (ADR-0014);
      *Delivered 2026-11-17:* `run --transcript` and `shell --transcript`
      record through `script`, redact host-side, store as evidence tagged
      `transcript`, and link the command. Off by default; only the redacted
      copy survives in the workspace. `script` inside the shipped images is
      unverified.
- [x] one readiness gate and a one-command start;
      *Delivered 2026-11-17:* `preflight` aggregates environment, engagement,
      scope binding and window, both hash chains, the stores, the image, disk,
      and an optional workspace limit into one exit code; `up` reuses the
      validated paths and adds no privileged option.
- [x] backup and restore runbook for host-side state
      ([backup-restore](runbooks/backup-restore.md)), including the pre- and
      post-restore verification steps.
- [x] migrate secrets and audit ownership to the `haibox-vault` identity;
      *Implemented (M2, ADR-0016):* `haibox vault migrate` copies and verifies
      each file byte for byte before removing the legacy copy. Encryption is
      *not* part of this: ADR-0002 keeps the store plaintext, so "key rotation"
      means ownership and permission migration, not re-keying.

**Status (2026-11-17):** six of seven items are delivered with unit coverage and
the check gate passes. The exit criterion has now been exercised end to end on
both halves. Host side: create, export, import into an empty data and config
directory, then verify — evidence digests matched, the audit chain validated,
the scope still validated, a report was built. Runtime side, against the
`haibox` Docker context (Engine 29.9.3): the restored engagement recreated its
network and a runner with the frozen health probe, which reached `healthy`;
`container ps` and `container stats` both reported it, and CLI cleanup left no
container or network behind. That run found and fixed a real bug — `ps` never
showed health because `docker ps` JSON has no health field. The only open item
is the vault identity migration, which waits on M2.

**Exit criteria:** complete engagement lifecycle can be executed, archived,
restored, and verified on a clean workstation without manual database or file
surgery.

## M4 — Restricted AI broker

**Goal:** add an AI lane without giving it the Docker socket.

- [ ] broker service implementing `ContainerRuntime` over a narrow RPC.
      **Enforcement core and socket delivered (2026-11-29, ADR-0020):**
      `haibox.broker` decides every request with a pure predicate — a
      per-engagement action ceiling that cannot be set to `exploit`, a
      deny-by-default operation allowlist that refuses mutating operations,
      and a constant-time bearer check against a stored SHA-256 digest
      (`0600`, no symlinks). `haibox.broker_socket` adds a local Unix-domain
      socket (mode 0600 in a 0700 directory, `SO_PEERCRED` owner check, bounded
      JSON requests) with an explicitly registered dispatcher: there is no
      generic command passthrough, and `run` has no handler until a separate
      AI runner image exists. 35 socket tests cover parsing limits, the owner
      check, refusal paths, and cleanup; `haibox broker serve` was exercised
      on the real CLI. **Not implemented:** the model adapter, the AI runner
      image, and the `run` handler over the socket. Nothing here talks to a
      model.
- [ ] separate AI runner image, workspace, network, and identity;
- [x] action classes exist and are recorded (ADR-0013); the broker must enforce a
      ceiling with them and may never run `exploit` without human approval.
      *Delivered (2026-11-29, ADR-0020):* the ceiling is enforced by
      `BrokerPolicy` and `exploit` is refused with `exploit_requires_human`
      even when a caller tries to widen the ceiling; the classes remain
      recorded in the command log.
- [ ] allowlisted operations, per-engagement quotas, and full audit.
      *Partial (2026-11-29):* the allowlist and the audit entries for
      `broker.initialized` / `broker.token_verified` / `broker.token_rejected`
      exist; per-engagement quotas do not.
- scope enforcement independent of the model;
- prompt-injection-resistant tool-output handling;
- manual lane remains fully functional with the broker disabled.

**Exit criteria:** the AI cannot create a privileged container, publish a port,
mount a host path, read a secret, or reach another engagement; every AI action
is attributable in the audit log.

**Status (2026-11-29):** the enforcement core and the local socket transport
are delivered and unit-verified (ADR-0020). The exit criterion is now
executable at the decision layer: a request above the ceiling, an `exploit`
request, a request for a mutating operation, and a request for another
engagement are all refused before anything is forwarded, and every decision
is auditable. The remaining work — the model adapter, the AI runner image,
and the independent scope enforcement inside a brokered `run` — is what turns
that decision layer into a live lane; it is **not** implemented and is not
claimed.

**Collaboration design (2026-12-01, ADR-0021, issue #24):** the shape of the
AI lane is now recorded. It is a second `ContainerSpec` in the same engagement
with role `ai-worker`, built by the same validated `from_engagement()` path, so
it inherits every runner invariant; it carries a role label for audit
attribution, talks only over the ADR-0020 socket with its own token, and does
not share a writable workspace with the manual lane — findings cross through a
brokered operation that records actor, task id, scope decision, and digest. The
tool surface starts with no MCP, no browser, and no shell. Reading the upstream
at the cited commit changed the reuse decision: ARTEX is AGPL-3.0 against an
MIT project, ships JWT auth, has no `7331` service or `ServerHost`/`ServerPort`
config, and its agent loop is the external `norma` dependency, so only the
ideas are reused and no code is vendored. Because `scoped` still has no
external egress (ADR-0012), the first AI milestone is restricted to `isolated`
and `none`. Nothing in this design is built.

## M5 — VPN gateway

**Goal:** safe external engagements.

- host-only VPN profile store and CLI (done, unit-tested);
- separate gateway specification and lifecycle (done, unit-tested);
- fail-closed gateway verification and runner-start gate, including full and
  split-tunnel lab routes (done, unit-tested, ADR-0018);
- experimental gateway image definition, built and verified but scan-red against real Docker (`haibox/vpn-gateway`);
- WireGuard and OpenVPN adapters;
- runner attachment to the gateway;
- kill switch on tunnel loss, DNS leak prevention, IPv6 handling;
- host-only custom tools for all profiles (done, unit-tested and real-Docker verified, ADR-0019), including per-profile scoping by materialisation (`--profile`, `custom-tools show`, real-Docker verified 2026-12-01);
- provider registry (generic WireGuard/OpenVPN first; commercial providers
  only after their terms are reviewed);
- tests for disconnect, reconnect, and route fallback.

**Exit criteria:** tunnel drops immediately sever all runner egress; zero
packets leak to the local LAN or host default route; DNS resolves exclusively
through the tunnel.

## M6 — Packaging and release

**Goal:** reproducible distribution.

- signed image builds and SBOM attestations (Cosign / in-toto);
- tool inventories and a scheduled delta scan gate (ADR-0015, implemented
  2026-11-17): `image inventory` derives a deterministic inventory from the
  manifest, `image verify` attributes output per tool and can assert a pinned
  version, and a weekly workflow rebuilds and fails only on *new*
  HIGH/CRITICAL findings. No baseline is committed and the workflow has never
  run; the delta logic is unit-tested;
- lockfile committed and audited;
- standalone binary packaging (pex / PyInstaller / RPM) and install tests;
- semantic versioning and automated changelog generation;
- public name decision, logo, and branding finalization;
- independent security review before any public release.

**Exit criteria:** reproducible builds verified from clean source clone; signed
artifacts verify against public key; end-to-end installation test passes on
Fedora and Debian.

## M7 — Desktop / GUI (optional)

A thin client over the same CLI and broker interfaces. It must not add a new
privileged path.

**Prototype state (2026-11-11):** design review and readiness prototype only.
[ADR-0011](adr/0011-gui-session-in-existing-runner.md) chooses the existing
GUI-enabled runner over a per-engagement sidecar and fixes an engagement-bound
Unix-socket relay, independent Xpra file authentication, deny-by-default
forwarding, and isolated-network restriction. The prototype passed Fedora 44 X11
and headless-Wayland display/surface tests, plus authentication,
cross-engagement, concurrency, detach, stop, and cleanup negatives. It did not
pass the image vulnerability gate: Grype covers Fedora 44 but reports 4
CRITICAL and 61 HIGH findings (superseded by the Fedora 46 image below). A
2026-11-12 hardening pass added fail-closed isolated/empty-scope preflight,
canonical scope-file comparison, exact network membership checks, private
password and socket directories, credential rotation and removal, bounded relay
cleanup, and a verified session replacement that
refuses to reset the runtime, replace the credential, or start a second server
until the previous server is confirmed gone. The hardened scripts were re-run on
a disposable real Docker endpoint with 64 fake-runtime regressions covering the
same paths.

**Program (2026-11-12):** the GUI production program runs in
`docs/superpowers/plans/2026-11-12-gui-production-program.md` — image
security and vulnerability remediation first, then the production runtime in
`src/haibox/gui/`, then the CLI, desktop compatibility, adversarial testing,
and an independent acceptance review.

**Program status (2026-11-12):** the runtime now lives in `src/haibox/gui/`
and `haibox gui start|attach|stop|status` exist, but every command refuses
while the GUI image is experimental, so the feature is not enabled. The
eligibility rules, the private credential handling, the verified
stop-before-reset, the bounded relay, the explicit limits, the audit events,
and the adversarial tests are in place and verified; the image rebuild on the
Fedora 46 stable release is still outstanding.

**Not started:**

- the rebuild of the GUI image on the Fedora 46 stable release (the candidate
  image scans clean but its base is still a pre-release snapshot);
- a reviewed Xpra client/server version matrix;
- a real Fedora Workstation Wayland input test;
- Debian packaging and host-client distribution.

**Exit criteria:** the image gate is accepted on a stable Fedora base (the
candidate image already scans clean, but its base is still pre-release), the
relay and session lifecycle are product code with negative integration tests,
GUI refuses non-isolated networks and external scopes, and the host-client
matrix (X11 and Wayland) is recorded.

## Deferred indefinitely

- Windows and macOS runners;
- Kubernetes deployment;
- multi-tenant SaaS;
- automatic exploitation or lateral movement;
- any feature that requires mounting the Docker socket into a runner.
