# ADR-0013: Vault identity, off-VM sink, workspace quotas, and scoped egress

- Status: Accepted; implemented in M2. The vault identity, the append-only
  off-VM sink, the workspace quota, the egress proxy policy, and the proxy's
  container lifecycle are in the source, and the proxy was exercised against
  a real Docker endpoint. The end-to-end scoped engagement — the proxy and a
  real runner together — is still open, because creating a scoped runner
  applies the host nftables policy and needs root (see `docs/roadmap.md`).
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

### 3. The workspace quota is a daemon cap plus a host-side bound

`--storage-opt size=` is Docker's only native per-container disk quota, and it
caps the container's **writable layer**, not a bind mount. The workspace is a
bind mount, so the daemon cannot bound it.

HAIBOX therefore does both:

* the quota is passed to the daemon as `--storage-opt size=<quota>` and read
  back from `docker inspect` after creation, so a dropped or changed quota
  fails the creation like any other shape change;
* the workspace itself is accounted on the host: a runner is refused when the
  workspace already exceeds the quota, and `haibox container stats` reports
  the usage next to the limit.

The gap is stated plainly: between two `stats` calls a runner can fill the
workspace beyond the quota. A filesystem-level project quota (XFS) is the
answer for that and needs a dedicated volume and root, so it is not part of
this change.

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
* the loopback, link-local, and metadata ranges are refused whatever the
  scope says, so the proxy cannot be used to reach the host;
* a tool inside the runner that ignores the proxy variables gets no egress at
  all, which is the intended failure mode.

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
  from the off-VM sink.
* A command that cannot complete its sink copy fails, so "the data left the
  workstation" is never assumed.
* A workspace quota is a real bound on the container's writable layer and a
  reported bound on the workspace, not an enforced filesystem quota.
* The `scoped` profile can get controlled egress without a route, a
  capability, or a privileged container on the runner, but the egress path
  depends on the runner's tools honouring the proxy variables.

## Verification

* Unit tests cover the vault status, the ownership refusals, the migration,
  the sink append-only behaviour, the quota parsing and refusal, and the
  egress decisions and relay.
* The generated scoped ruleset is loaded into a real kernel in a private
  namespace (`unshare -rn nft -f`) and the read-back is checked against the
  policy that produced it: `tests/integration/test_scope_enforcement.py`.
* Against a real Docker endpoint the proxy container, the internal
  engagement network, and the egress segment were exercised together: an
  authorised destination was reachable through the proxy, a destination the
  scope did not name was refused with `403`, the loopback was refused even
  though the scope named it, and a client that ignored the proxy variables
  had no egress at all
  (`tests/integration/test_egress_proxy.py`).
* The end-to-end scoped engagement — the proxy and a real runner together —
  could not be exercised here: creating a scoped runner applies the host
  nftables policy, which needs root. The proxy side is therefore verified
  against a real endpoint and the runner side against the fake runtime.
* The Docker-level negative tests (a runner that ignores the scope file
  cannot reach an unauthorised address) need a root-capable Docker host and
  are skipped elsewhere.
