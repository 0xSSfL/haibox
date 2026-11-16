# ADR-0012: Scoped network enforcement — host boundary

- Status: Accepted; implemented in M2. Enforcement is structural (no route off
  the runner segment) plus a host-side policy the runner cannot start without.
  Negative integration tests and a controlled egress path remain open (see
  `docs/roadmap.md`).
- Date: 2026-11-16
- Related: ADR-0003 (scope enforcement layers), ADR-0010 (scoped connectivity
  profile), ADR-0008 (engagement network isolation), ADR-0009 (removal of the
  legacy `internal` profile)

## Context

ADR-0010 proposes a `scoped` connectivity profile whose only route is a
controlled gateway that enforces the engagement scope. Until now the `scoped`
profile existed as a non-internal bridge with a host-side nftables `forward`
chain, and ADR-0003's layer 4 (network policy) was therefore only partially
implemented. The M2 exit criterion — *a runner cannot reach an out-of-scope
address even when the tool ignores the scope file* — was not met.

This ADR records the root causes found in the 2026-11-16 investigation, the
enforcement model that replaces the prototype, and the boundaries of what is
enforced.

## Root causes

1. **The policy only hooked `forward`.** `NftablesPolicy.generate_ruleset()`
   emitted a single `chain forward`. Host-bound traffic — a runner connecting to
   a service listening on the host's bridge address — never traverses the
   `forward` hook; it is delivered to the host's `input` hook. The entire
   host-service surface was therefore unprotected by the engagement policy.
2. **The runner's default route pointed at the host.** `network_create()` only
   adds `--internal` for the `isolated` profile, so a `scoped` engagement got
   an ordinary bridge: the container's default route was the host bridge
   address, and Docker's NAT gave it unrestricted egress. The single
   `forward` chain was the only thing preventing that, so any gap in it — a
   rule-ordering mistake, a failed apply that was not detected, a re-resolution
   of a name — was an unrestricted-egress bug.
3. **Hostname scope entries were silently skipped.** `_parse_entry()` returns
   `("skip", "")` for anything that is not an address or CIDR, and the rule
   generator emitted a comment instead of a rule. A scope that mixed hostnames
   and addresses therefore enforced only the address part, while the operator
   read the scope file as fully authorized. A hostname *exclusion* was not
   enforced at all.
4. **Docker's embedded DNS was outside the policy.** Containers resolve through
   `127.0.0.11`, and Docker's resolver forwards to the host resolver. That is
   host-bound traffic (root cause 1) and was never filtered, so DNS worked
   even when the scope authorized no resolver. Nothing re-checked the resolved
   address against the scope, so a name that resolved outside the authorized
   set was reachable.
5. **The applied policy was never verified.** `apply()` checked only nft's exit
   code. It never read the table back, so a table that was created but left
   empty, or whose chain policies were not `drop`, was accepted as "applied".
6. **Scope revocation did not terminate existing flows.** Re-applying the
   ruleset flushed and replaced the rules, but conntrack state survived, so
   `ct state established,related accept` kept an already-established flow to
   a destination that had just been excluded or revoked.
7. **Nothing owned the runner's route.** The host was the router, so the
   enforcement point was one host table away from the host's other firewall
   state, and no component could assert "the runner's only route is the
   gateway". Docker bridge/IPAM semantics do not permit that assertion at all
   (see *Correction after empirical testing*), so the decision below removes the
   route instead: a `scoped` runner has no default route.
8. **No negative test existed.** The integration suite proved that authorized
   flows worked; nothing proved that an unauthorized one was blocked. This is
   still open: the negative tests need a root-capable Docker host.

## Decision

The `scoped` profile is enforced on the host's packet path for the engagement
bridge, with the scope compiled into one nftables table per engagement, and the
runner refuses to start unless that policy is applied **and verified**.

A per-engagement policy gateway container was the original plan. Disposable
container tests on the real Docker endpoint proved it cannot be the runner's
next hop (see *Correction after empirical testing* below), so the gateway
container is **not** part of this decision. What is implemented is the host-side
boundary plus an explicit refusal to start a scoped runner without it.

### Topology

```text
runner (haibox-<id>-net, --internal, no default route)
   │  L2 segment; the only reachable peers are the engagement's own containers
   ▼
host bridge br-<id>  ──  inet haibox-<id>
                          input:   drop everything from the runner bridge
                          forward: scope allowlist, drop by default
```

- The runner network is `--internal` with Docker's `isolated` gateway mode, so
  the host has **no address** on the bridge and the runner has **no default
  route**. Out-of-scope traffic has no path off the L2 segment; this is the
  property that makes the block structural rather than rule-dependent.
- Because there is no route, no traffic leaves the engagement, including
  authorized external targets. `scoped` therefore currently means *strictly less
  than* the scope file, never more: it cannot reach external addresses at all.
  Providing controlled egress is separate work, and it must not be described as
  done until a design that Docker bridge semantics actually permit has been
  built and tested.
- The host-side table remains the defence for the paths that do exist: host-bound
  traffic from the engagement bridge (host services, the bridge address, Docker's
  embedded DNS, the metadata address) is dropped in an `input` chain, and the
  forward chain keeps the scope allowlist in place for any future egress path.

### Enforcement points

| Layer | Where | Enforces |
|---|---|---|
| Kernel routing | runner network (`--internal`) | no default route, no host address on the bridge: no path off the segment |
| Host input policy | `inet haibox-<id>` `input` | host-bound traffic from the runner bridge (host services, loopback, link-local, metadata, DNS) is dropped |
| Host forward policy | `inet haibox-<id>` `forward` | `policy drop`; scope addresses/ports are accepted, exclusions dropped first |

### Rules

- **Fail closed.** The runner is not created unless the policy is applied *and*
  the table is read back and verified. There is no fallback to bridge routing,
  and the network is never created as a plain bridge.
- **Exclusions win.** Scope exclusions are compiled before the allowlist.
- **Empty scope permits no egress.** With no allowed entries nothing is accepted.
- **Hostnames are rejected.** The network layer cannot enforce a name, and
  address pinning is not implemented, so a scope containing a name-based entry is
  refused rather than silently enforced in part.
- **Reply traffic is scoped to the bridge.** The accept rule for established
  flows is `oifname <bridge>`, not a blanket `ct state established accept`, so a
  destination that was just revoked stops matching an accept rule.
- **Verification is part of applying.** After loading, the table is read back and
  its chains, drop policies and bridge coverage are checked. A policy that does
  not verify is a failure, not a warning.
- **The host firewall is untouched.** Each engagement owns one table
  (`inet haibox-<id>`); teardown removes that table. No global flush, no change
  to unrelated rules.

### Auditing

Policy application, verification and lifecycle events are recorded in the
host-side audit log. Per-flow denial logging is not implemented; when it is, it
must be bounded and must not capture payloads.

## Correction after empirical testing (2026-11-16)

An earlier draft of this ADR claimed a policy gateway container would hold the
runner's default route. Disposable-container tests on the real Docker endpoint
disproved it. Recorded here rather than quietly edited, because the conclusion
changes the design.

### What the tests showed

| Probe | Result |
|---|---|
| `network create --subnet A --gateway G`, then `run` on it | `default via G dev eth0` — the runner's default route is `G` |
| who owns `G` on that network | the **host** bridge (`ip -4 addr show br-<id>` → `G/24`); `docker create --ip G` fails with *Address already in use* |
| `network create --internal --subnet A --gateway G` | host has **no** address on the bridge, and the runner gets **no default route at all** — only `A dev eth0` |
| `--internal` + `gateway_mode=isolated` | host has no address, so nothing is reachable except same-subnet peers (L2) |
| runner → same-subnet peer container on an internal net | reachable (`PEER_REACHABLE`) |
| `--sysctl net.ipv4.ip_forward=1` on a read-only container with `NET_ADMIN` | accepted |

### Consequence

Docker bridge/IPAM makes the runner's next hop either **the host bridge** or
**nothing**. A container can never be the IPAM gateway, so "the runner's only
route is the gateway container" is not achievable with Docker bridge networking.
An `--internal` network gives no default route, which blocks out-of-scope traffic
by construction but also blocks authorized external targets.

The enforcement point that does work and can be verified from the host is the
host's own packet path for the engagement bridge — which is what this ADR now
decides. That keeps the host in the data path, an objection the "Alternatives
considered" section raised. The objection stands: this is one host table away
from unrestricted egress, and Docker's own `FORWARD` rules for the same bridge
must not be able to accept what this table drops. Proving that ordering is a
prerequisite for claiming enforcement, and it needs the negative integration
tests plus a root-capable host to run them.

Authorization semantics that hold today, stated plainly:

- the runner has no route off its own L2 segment;
- out-of-scope **addresses** are dropped at the network layer;
- hostnames are unenforceable and refused for `scoped`;
- a scope with no resolvable addresses permits no egress.

## Consequences

- The host-bound bypass this ADR found is addressed in code: traffic from the
  engagement bridge to the host is dropped by an `input` chain, and the chain is
  part of what verification checks before a runner is created. On an `--internal`
  bridge the host also has no address, so there is nothing to reach. **Not yet
  proven on a real endpoint** — `nft` requires root, so the recorded evidence is
  unit-level with a scripted runner.
- A revoked or excluded destination stops matching an accept rule, because the
  reply rule is scoped to the engagement bridge instead of accepting every
  established flow.
- The default profile is unchanged. `isolated` remains the default and the
  recommended profile.
- **`scoped` does not provide external egress.** It is strictly more restrictive
  than `isolated`: a runner cannot reach an out-of-scope address, and it also
  cannot reach an authorized external one. Operators who need external targets
  must not treat `scoped` as the supported path yet.
- Hostname scopes stay advisory-only for `isolated` and are refused for `scoped`.
- This is **not** yet a complete ADR-0003 layer 4. The open items are recorded in
  `docs/roadmap.md`: negative integration tests against a root-capable Docker
  host, proof that Docker's own `FORWARD` rules cannot accept traffic this table
  drops, and a controlled egress design that Docker bridge semantics permit.

## Alternatives considered

- **Proxy HTTP through the gateway.** Rejected by ADR-0003: it fails for
  non-HTTP tools and does not cover raw sockets.
- **Give the runner the host bridge as its gateway and filter on the host.**
  Rejected at first because it cannot express "the only route is the gateway".
  The empirical tests then showed no Docker bridge design *can* express that, so
  this is what is implemented — with the limitation recorded above rather than
  hidden.
- **A gateway container as the runner's next hop.** Not implementable: the IPAM
  gateway address belongs to the host bridge, and a container cannot take it
  (*Address already in use*). On an `--internal` network there is no default
  route at all. See *Correction after empirical testing*.
- **TPROXY into the gateway.** Rejected for now: it preserves the original
  destination, but it needs `IP_TRANSPARENT` in the gateway and careful
  conntrack handling, and it fails closed in a way that is hard to verify. It is
  the most promising route to controlled egress if that work is picked up.

