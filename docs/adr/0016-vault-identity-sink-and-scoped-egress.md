# ADR-0016: Vault identity, off-VM sink, workspace quotas, and scoped egress

- Status: Accepted; implemented in M2. The vault identity, the append-only
  off-VM sink, and the egress proxy policy and lifecycle are in the source,
  and the proxy was exercised against a real Docker endpoint. The workspace
  quota is **not** implemented as an enforced limit; requesting one is
  refused and strict enforcement is a release blocker (see section 3). The
  end-to-end scoped engagement — the proxy and a real runner together — is
  still open, because creating a scoped runner applies the host nftables
  policy and needs root (see `docs/roadmap.md`).
- Date: 2026-11-17
- Related: ADR-0002 (host-only data and vault identity), ADR-0010 (scoped
  connectivity profile), ADR-0012 (scoped network enforcement), ADR-0008
  (engagement network isolation profile)

## Context

M2 asks for four things that the MVP did not have: a separate identity for
the secrets and the audit chain, an append-only copy of the audit trail and
the evidence outside the workstation, a bound on the disk a runner can fill,
and controlled external egress for the `scoped` profile.

ADR-0002 recorded the first as an accepted gap: the secret store and the
audit log were owned by the operator account, the same account a runner uses.
The second, third, and fourth were never designed.

## Decision

### 1. The vault identity is numeric, not a system account

HAIBOX does not manage host users, and creating one needs root that the
platform deliberately does not require. The vault identity is therefore a
uid/gid pair in the configuration (`vault.uid`, `vault.gid`) that an operator
provisions once.

* `haibox vault init` creates the vault layout (`secrets/`, `audit/`) with
  mode 0700 and hands it over: directly when the CLI runs as root, otherwise
  by printing the `chown` command an administrator has to run.
* `haibox vault status` reports the path, the identity, the owner, the mode,
  and every problem that keeps the vault from being usable.
* `haibox vault migrate` moves the legacy secret store and audit chains into
  the vault. Every file is copied, verified byte for byte, and only then
  removed, so the migrated chain still verifies.

When the identity is configured, the secret store and the audit chains move
out of the engagement directory into the vault, and every read and write
checks that the vault identity owns them and that nothing is reachable by
group or other. A mis-provisioned vault **fails closed**: the command stops
instead of silently degrading to operator-owned state. The runner identity is
compared with the vault identity, because a vault the runner can read is not
a boundary.

When no identity is configured the layout is unchanged and the status reports
the vault as unprovisioned, so a workstation install still works.

### 2. The off-VM sink is append-only and fails closed

`sink.path` points at a directory on another host or another volume. Audit
entries are appended to `<sink>/audit/<chain>.jsonl` and evidence artifacts
are copied to `<sink>/evidence/<engagement>/<id>` with mode 0400. Nothing in
the sink is ever rewritten or removed; a second copy of an evidence id is
refused.

The sink copy happens *after* the local write. If the sink is configured and
the copy fails, the command reports the failure: the operator has to know that
the data did not leave the workstation. The local chain stays authoritative,
and the sink copy is the same hash chain, so it verifies on its own.

A failed copy leaves the sink *behind* the local chain, and that is handled
explicitly rather than silently:

* every append checks the sink's current tail, so an entry whose
  `prev_hash`/`seq` does not continue the sink chain is refused instead of
  appending a gap; a later successful write therefore cannot grow a broken
  chain;
* a duplicate delivery of an entry the sink already holds is accepted without
  writing it twice;
* `haibox audit sink-status` reports, per chain, whether the sink copy is in
  sync, behind, divergent, ahead, or corrupt, and exits 1 if any copy is not
  complete;
* `haibox audit sink-reconcile` appends only the missing local suffix. It
  refuses to touch a sink that is divergent, ahead, or corrupt, because
  rewriting it would destroy evidence; the operator has to decide which copy
  is authoritative.

A torn trailing line from an interrupted append is detected and reported; it
is never ignored, and recovery never rewrites the sink.

### 3. The workspace quota is not enforced in this build

`--storage-opt size=` is Docker's only native per-container disk quota, and it
caps the container's **writable layer**, not a bind mount. The workspace is an
independently bind-mounted host directory, and the runner's root filesystem is
read-only, so the storage option bounds nothing the runner can fill. On a
daemon whose storage driver has no project-quota support it also makes the
container impossible to create.

A start-time size check is equally insufficient: the runner can fill the
workspace after the check and before the next `container stats` sample.

This change therefore does **not** claim a workspace quota. A requested
`--workspace-quota` is refused with an explicit error at engagement creation
and at container-spec construction, no `--storage-opt` is emitted, and the
missing strict enforcement is recorded as an open release blocker in
`docs/roadmap.md`. The earlier release notes that described the storage option
as a bound are corrected in `docs/verification-status.md`.

The acceptable implementations — an XFS/ext4 project quota on a dedicated
volume, or a per-engagement filesystem — need root and a host provisioning
step, so they belong in a separately reviewed change, not in this one.

### 4. Scoped egress is a scope-enforcing proxy, not TPROXY

ADR-0012 proved that a container can never be the IPAM gateway of a Docker
bridge and that an `--internal` engagement network leaves the runner without
a default route. TPROXY therefore cannot work: the runner's packet to an
external address never leaves the bridge, so no rule on the host can redirect
it, and the runner cannot add a route itself (all capabilities are dropped).

What still works is a *userspace* proxy the runner can address directly:

* the runner keeps no route and no capability, and gains `HTTP_PROXY`,
  `HTTPS_PROXY`, and an empty `NO_PROXY`;
* the proxy refuses every destination the scope does not authorise, with the
  exclusions winning over the allow-list and the port list applied after the
  host match, using the same `ScopeMatcher` the advisory scope uses;
* a hostname is resolved once, **every** resolved address is validated, and
  the proxy connects to a validated numeric address — never to the name
  again — so a second lookup (DNS rebinding) cannot move the connection out
  of the decision;
* the loopback, link-local, and metadata ranges are refused whatever the
  scope says, and IPv4-mapped IPv6 addresses are folded before the check;
* a resolved private or reserved address is reachable only when the scope
  names that address or network explicitly, so an authorised hostname whose
  DNS answer points at host infrastructure does not become a way into it;
* the default gateway of the egress segment (the Docker host) is refused even
  when a scope entry names it;
* a tool inside the runner that ignores the proxy variables gets no egress at
  all, which is the intended failure mode.

Scope changes have a defined lifecycle: the proxy reads the scope file once,
and the scope file is mounted as a single file that a scope edit replaces
atomically. A running proxy would therefore keep the old inode and the old
policy, so `haibox scope edit` restarts the proxy after writing the new scope.
The restart drops every proxied connection and reloads the new file; if the
proxy does not come back, the command fails and the runner has no egress.
The engagement's nftables allowlist is compiled from the scope when the runner
is created, so a scope edit rewrites and re-verifies it as well whenever the
runner container exists; if that policy cannot be rewritten (including when a
scope entry cannot be expressed in nft), the runner is stopped rather than
left running under the older, wider table. `container start` and `container
restart` re-apply and verify the table too, and so does every command that
starts a runner implicitly (`haibox run`, `haibox shell`), because nftables
state does not survive a host reboot and a runner must not start without its
policy. A proxy that an operator stopped stays stopped:
a scope edit does not re-enable an egress path by itself. Archiving or
destroying an engagement stops the proxy and the runner, so a revoked
engagement cannot keep scanning.

The proxy speaks plain HTTP and `CONNECT`. It runs in its own container, not
inside the runner:

* the proxy container joins the engagement network — the same internal
  segment the runner is on — and, second, an *egress segment*: a plain
  bridge with a default route that no runner ever joins. The engagement
  network is internal, so it never contributes a route; the proxy's route
  off the host therefore comes from the egress segment alone;
* the proxy is not privileged: no capabilities, no devices, no published
  port, a read-only root filesystem, and only two read-only mounts — the
  scope file it enforces and the platform package it runs from;
* it runs from the smallest catalog image, `haibox/core`, which has Python
  and the standard library and none of the platform's dependencies. The
  matcher it uses is the platform's own: `haibox.matching` holds the scope
  matching with no dependency on the platform's data model, so the proxy
  reads the scope file and enforces exactly the rules the CLI shows, and a
  test asserts that the two agree on every decision.

`engagement init --network scoped --egress-proxy` records the choice in the
engagement snapshot; the CLI creates and starts the proxy before the runner,
points the runner at it, and removes the proxy and its segment with the
engagement.

## Consequences

* The secrets and the audit chain of a vault-provisioned workstation are
  owned by an identity the runner cannot use, and their loss is recoverable
  from the off-VM sink. A sink that fell behind is detected and repaired by
  appending only the missing suffix; a divergent or corrupt sink is reported
  and left untouched.
* A command that cannot complete its sink copy fails, so "the data left the
  workstation" is never assumed.
* **A workspace quota is not enforced.** The request is refused instead of
  being silently downgraded to an advisory check, and strict enforcement is a
  release blocker.
* The `scoped` profile can get controlled egress without a route, a
  capability, or a privileged container on the runner, but the egress path
  depends on the runner's tools honouring the proxy variables.
* **The proxy is HTTP/CONNECT-only.** There is no SOCKS, no UDP, no raw TCP and
  no ICMP. Honouring the proxy variables is therefore necessary but not
  sufficient: `nmap -sU`, `nmap -sS`, `netexec`, and `impacket` cannot use this
  path even when configured for it. This is a capability gap for the catalog's
  actual work, not a scope leak — a tool that ignores the variables has no
  route and gets no egress at all.
* A scope change takes effect when the proxy restarts; an existing proxied
  connection is terminated rather than allowed to outlive its permission.

## Verification

* Unit tests cover the vault status, the ownership refusals, the migration,
  the sink append-only behaviour and recovery (`sink-status`/`sink-reconcile`,
  gap detection, duplicate delivery, divergence and corruption refusals), the
  workspace-quota refusal, and the egress decisions, resolution rules and
  relay.
* The generated scoped ruleset is loaded into a real kernel in a private
  namespace (`unshare -rn nft -f`) and the read-back is checked against the
  policy that produced it: `tests/integration/test_scope_enforcement.py`.
* Against a real Docker endpoint the proxy container, the internal
  engagement network, a target container on the egress segment, and the
  egress segment were exercised together: an authorised private target was
  reachable through the proxy (`200`); a hostname resolving to that private
  address was refused until the scope named the address explicitly; the
  Docker host gateway was refused even though the scope named it (`403`); the
  loopback was refused; a destination the scope did not name was refused; and
  a client that ignored the proxy variables had no egress at all. A second
  test tightened the scope, restarted the proxy, and verified that an
  established tunnel was dropped and the target refused afterwards
  (`tests/integration/test_egress_proxy.py`).
* The end-to-end scoped engagement — the proxy and a real runner together —
  could not be exercised here: creating a scoped runner applies the host
  nftables policy, which needs root. The proxy side is therefore verified
  against a real endpoint and the runner side against the fake runtime.
* The Docker-level negative tests (a runner that ignores the scope file
  cannot reach an unauthorised address) need a root-capable Docker host and
  are skipped elsewhere.
