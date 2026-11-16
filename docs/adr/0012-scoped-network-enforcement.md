# ADR-0012: Scoped network enforcement — host boundary and policy gateway

- Status: Accepted; implemented in M2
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
   gateway".
8. **No negative test existed.** The integration suite proved that authorized
   flows worked; nothing proved that an unauthorized one was blocked.

## Decision

The `scoped` profile becomes a two-network boundary with a managed policy
gateway, and the enforcement point moves out of the host's routing path into
the gateway.

### Topology

```text
runner (haibox-<id>-runner-net, default route → gateway)   gateway (haibox-scoped-gateway-<id>)
   │                                                            │
   │  L2 segment, dst = gateway IP                            │  forward: scope allowlist only
   ▼                                                            ▼
host bridge (host-side input protection)              haibox-<id>-egress-net (egress bridge)
```

- The runner network is created with an explicit subnet and an explicit
  `--gateway` address that is reserved for the gateway container. The runner's
  default route is therefore the gateway, never the host bridge. The host
  bridge address stays reachable only as an address, and the host-side policy
  drops everything the runner sends to it.
- The egress network is a separate labelled bridge with egress. Only the
  gateway attaches to it; a runner is never attached to it.
- The gateway is a container with a narrow capability set (`NET_ADMIN` only),
  a read-only root filesystem, and the compiled ruleset mounted read-only. The
  runner has no `NET_ADMIN`, no Docker socket, and no way to reach the
  gateway's control plane.

### Enforcement points

| Layer | Where | Enforces |
|---|---|---|
| Kernel routing | runner network | the runner's only route is the gateway; no host default route exists |
| Host input policy | `inet haibox-<id>` | host-bound traffic from the runner bridge (host services, loopback, link-local, metadata, DNS) is dropped |
| Gateway forward policy | `inet haibox-scope` inside the gateway | only scope destinations, protocols and ports are forwarded; everything else is dropped, including the egress subnet |
| Gateway input policy | `inet haibox-scope` inside the gateway | the gateway exposes no service; its input chain drops unsolicited traffic |

### Rules

- **Fail closed.** The gateway is created and verified *before* the runner. If
  the ruleset cannot be loaded, if the verification fails, or if the gateway is
  absent, the runner is not created. There is no fallback to bridge routing.
- **Exclusions win.** Scope exclusions are compiled before the allowlist in
  both layers.
- **Empty scope permits no egress.** With no allowed entries the gateway
  forwards nothing.
- **Hostnames are rejected for scoped access.** The network layer cannot
  enforce a name, and pinning a name to an address is not implemented. A
  scoped engagement whose scope contains a hostname is refused with an
  explanation instead of silently enforcing less than the file says.
- **Revocation terminates flows.** Re-applying the policy flushes the
  engagement's conntrack entries, so a flow to a destination that was just
  excluded stops.
- **Verification is part of applying.** After the ruleset is loaded, the table
  is read back and its chain policies and rules are checked. A policy that
  does not verify is a failure, not a warning.
- **The host firewall is untouched.** Each engagement owns one table
  (`inet haibox-<id>`); teardown removes that table. No global flush, no
  change to unrelated rules.

### Auditing

Policy application, verification, update, denial and lifecycle events are
recorded in the host-side audit log. The gateway writes denied-flow records to
a host-only file with a bounded size and without payload capture; the host
ingests them into the audit chain.

## Consequences

- The `scoped` profile is no longer a prototype: an out-of-scope destination is
  unreachable at the network level, and the negative integration tests prove
  it.
- The default profile is unchanged. `isolated` remains the default and is
  unaffected by this ADR.
- The gateway image is a catalog image with the same build, verify and scan
  discipline as the other six.
- The `scoped` profile requires explicit operator configuration: a scoped
  engagement, a resolvable scope of addresses, and the gateway image.
- Address pinning for hostnames is still not implemented. Hostname scopes stay
  advisory-only for the `isolated` profile and are refused for `scoped`.

## Alternatives considered

- **Proxy HTTP through the gateway.** Rejected by ADR-0003: it fails for
  non-HTTP tools and does not cover raw sockets.
- **Give the runner the host bridge as its gateway and filter on the host.**
  Rejected: it keeps a single host table between the runner and unrestricted
  egress, and it cannot express "the only route is the gateway".
- **TPROXY into the gateway.** Rejected for now: it preserves the original
  destination, but it needs `IP_TRANSPARENT` in the gateway and careful
  conntrack handling, and it fails closed in a way that is hard to verify.
  The gateway-as-router design achieves the same property without it.
