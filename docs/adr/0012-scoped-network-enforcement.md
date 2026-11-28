# ADR-0012: Scoped network enforcement — host boundary

- Status: Accepted; implemented in M2, with three defects found in review on
  2026-11-17 fixed and four more found on 2026-11-26 (see *Defects found in
  review*). Enforcement is structural (no route off the runner segment) plus a
  host-side policy the runner cannot start without. Negative integration tests
  against a real Docker endpoint and a controlled egress path remain open (see
  `docs/roadmap.md`).
- Date: 2026-11-16, revised 2026-11-17 and 2026-11-26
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
  refused rather than silently enforced in part. This is enforced in the creation
  path, not only in the generator: `DockerCli._scoped_scope()` calls
  `network_rules(scope, reject_hostnames=True)` before the network is created, so
  a name scope raises `ScopeError` and aborts with no network, no policy and no
  container. The generator is fail-closed too — it raises rather than emitting a
  comment where a rule belongs.
- **Reply traffic is scoped to the bridge.** The accept rule for established
  flows is `oifname <bridge>`, not a blanket `ct state established accept`, so a
  destination that was just revoked stops matching an accept rule.
- **Verification is part of applying.** After loading, the table is read back and
  the listing is parsed per chain: each chain's own hook, priority and policy,
  the input drop for the bridge, the protected range drops, the scope allowlist
  (addresses *and* ports), the scope exclusions and their ordering before the
  allowlist, and the bypass/reply/same-bridge rules. Any deviation — including an
  accept rule the scope does not authorize — is a failure, not a warning. See
  *Defects found in review* for the substring check this replaced.
- **The policy mirrors the advisory matcher, ports included.** An entry that
  names a port is accepted on that port only, and an entry whose port the scope
  port allow-list excludes produces no accept at all, because `ScopeMatcher`
  can never allow it either. The network layer is never wider than the matcher.
- **The host firewall is untouched.** Each engagement owns one table
  (`inet haibox-<id>`); teardown removes that table. No global flush, no change
  to unrelated rules.

### Auditing

Policy application, verification and lifecycle events are recorded in the
host-side audit log. Per-flow denial logging is not implemented; when it is, it
must be bounded and must not capture payloads.

## Defects found in review (2026-11-17)

Three defects in the first implementation of this ADR were found by review and
reproduced before fixing. They are recorded here rather than edited away,
because two of them made the profile *wider* than the scope file and one of them
made the enforcement claim false.

1. **The runtime never rejected hostname scopes.** The rule above said hostnames
   were refused, but only the generator's helpers did any classification, and
   `DockerCli._require_scoped_enforcement()` never called
   `network_rules(scope, reject_hostnames=True)`. A scope of `["example.com"]`
   therefore produced a scoped runner whose ruleset contained a *comment* where
   the allow rule belonged: the operator read the scope as enforced and nothing
   was. **Fix:** the creation path classifies the scope with
   `reject_hostnames=True` before the network is created, so the run aborts with
   `ScopeError` and no container; and the generator raises instead of emitting a
   comment.
2. **Per-entry ports were discarded, making the policy wider than the scope.**
   `classify_entry()` returns an `AddressRule.port` and `_parse_entry()` threw it
   away. `Scope(allowed=["192.0.2.10:8443"], allowed_ports=[443])` generated
   `ip daddr 192.0.2.10 tcp dport 443 accept`, while
   `ScopeMatcher.check("192.0.2.10", 443)` denies it. **Fix:** the generator now
   mirrors `_rule_matches` and `_exclusion_matches` exactly (entry port narrows
   the accept; an entry port outside the port allow-list emits no accept; an
   exclusion with a port drops that port and port-less traffic; an exclusion
   without a port drops the address). Per-entry and port-list widening cases have
   negative regression tests.
3. **Verification was substring matching and fail-open.** `verify()` asked only
   whether `hook forward`, `policy drop`, `hook input` and `iifname "<bridge>"`
   appeared anywhere in the listing. Three policies that enforce nothing passed:
   a `forward` chain with `policy accept` (the `policy drop` it matched was in
   the *input* chain), a correct structure whose allowlist named another address,
   and a correct structure with every protected-range drop missing. **Fix:**
   verification parses the listing per chain and checks each chain's hook,
   priority and own policy, the protected drops, the scope allowlist by address
   *and* port, the exclusions and their ordering, the bypass/reply/same-bridge
   rules, and rejects any accept rule the scope does not authorize. The
   `comment "..."` clause is stripped before matching, so a rule-shaped string
   inside a comment cannot satisfy a check.

## Defects found in review (2026-11-26)

4. **A CIDR entry with a port made the policy wider than the matcher.**
   `_split_host_port()` in `policy/scope_rules.py` stripped a `:port` suffix
   before testing for `/`, so `classify_entry("10.0.0.0/8:443")` returned an
   `AddressRule` with `port=443` and the generator emitted

       ip daddr 10.0.0.0/8 tcp dport 443 accept
       ip daddr 10.0.0.0/8 udp dport 443 accept

   while `_rule_from_entry()` in `scope.py` tests for `/` first and passes the
   whole string to `ip_network()`, so `ScopeMatcher` raised
   `invalid CIDR or hostname`. The network layer therefore accepted a target the
   advisory matcher could not evaluate. **Fix:** a CIDR carries no port of its
   own, so the suffix is left intact and both layers refuse the entry. This is
   the same direction as defect 2: narrow the network side, never widen
   enforcement. Regression tests now assert the directional invariant over a
   matrix of entry shapes — the network layer may be narrower than the matcher
   (that is how host names are refused), but it must never accept an entry the
   matcher rejects.

5. **The first fix for defect 4 was incomplete: the bracketed branch stayed
   loose.** Guarding only the CIDR case left `_split_host_port()`'s
   `startswith("[")` branch taking `host = value[1:closing]` and
   `rest = value[closing + 1:]` **without validating `rest`**. Any remainder that
   was not exactly `":" + digits` was silently ignored and the host returned with
   `port=None`, so:

   - `[10.0.0.1]/8`, `[::1]junk`, `[10.0.0.1]:`, `[10.0.0.1]:abc`, `[::1]]`
     produced `ip daddr 10.0.0.1 accept` while `ScopeMatcher` rejected the
     entry — the same widening as defect 4; and
   - `[10.0.0.1]:+443` and `[::1]: 443` were split into host + **no port**
     while the matcher pinned port 443, so the rule accepted **every port**.
     Nothing raised, `validate_scope` reported `valid=True`, and the scope file
     read as port-restricted. This was the worst form found: a silent
     widening rather than a crash.

   `str.isdigit()` also accepted non-ASCII digits, so `[10.0.0.1]:０` yielded
   `port=0` while the matcher refused it. **Fix:** the split is now strict in
   both branches. Anything that is not exactly one host followed by `:` and an
   ASCII port in `1..65535` returns the entry unsplit, so `classify_entry()`
   fails to parse it and refuses it. Regression tests cover each malformed
   bracketed shape plus the valid forms, and the parity matrix includes the
   bracket cases. A 51k-input sweep over brackets, ports, CIDRs, whitespace and
   random fuzz found zero remaining "network accepts, matcher rejects" cases on
   either the allowed or the excluded side.

   Recorded rather than edited away because the lesson is the invariant, not the
   patch: the first fix was written from a single example (`CIDR:port`) instead
   of from the property, so it closed the example and left the class of bug
   open. The property is that **entry parsing on the network side must be at
   least as strict as `ScopeMatcher`'s, everywhere**, and it is now tested that
   way.

6. **The scope normaliser changed what an entry meant, and defect 4's fix
   routed the create path through it.** `_normalise_entries()` rebuilt an entry
   as `f"{host}:{port}"`, but `_rule_from_entry()` stores an IPv6 host
   **unbracketed**. So `[::1]:443` normalised to `::1:443`, which is a
   *different IPv6 address*: the authorized target `(::1, 443)` was denied and
   an address that was never in scope was allowed. A port-pinned wildcard was
   worse — `*.example.com:443` became `*.example.com`, dropping the port and
   widening the entry to every port, with nothing raised and `validate_scope`
   reporting `valid=True`.

   The normaliser bug predates defect 4 and already affected `scope edit`, but
   `engagement init` previously wrote the raw entry, so routing `init` through
   `validation.normalised` (the fix for defect 3) introduced the regression on
   the primary create path. **Fix:** `_format_host_port()` re-brackets IPv6
   literals and keeps the port for every kind, so the round-trip invariant
   `_rule_from_entry(_format_host_port(r)) == r` holds. Tests assert that
   invariant over a matrix of entry shapes, and assert at the CLI level that the
   written `scope.json`, once recompiled, still matches the targets that were
   requested — checking the JSON text alone would have missed both cases.

   The lesson is the same one as defect 5, one layer up: a normaliser is a
   *semantics-preserving* rewrite, so it needs a round-trip property test rather
   than examples of shapes that happen to be safe.

7. **`engagement import --check` approved archives a real import rejects.**
   `check_only` returned from `verify_archive()` before the new scope compile
   ran, so `--check` reported success on an archive that `import` then refused.
   **Fix:** the scope compile moved into `verify_archive()`, so verification and
   import agree by construction.

The generator and verifier are also covered by a captured `nft list table`
listing: the ruleset was loaded with `unshare -rn nft -f` (a user namespace with
its own network namespace, so the host firewall is untouched) and the parser is
tested against nft's canonical output (`priority 0` → `priority filter`). The
host-bound block was additionally demonstrated at packet level inside
`unshare -rmn` (bridge + veth + netns: the host bridge address was reachable
before the ruleset was loaded, and `NO_BLOCKED` after). Those probes are
scratch evidence, not a recorded integration test — see *Consequences*.

### What these fixes do and do not prove

- Proven: the generated ruleset loads in a real kernel, nft accepts it, the
  parser reads it back in nft's canonical form, and within a private network
  namespace the host-bound path is blocked once the table is loaded.
- Not proven: that Docker's own `FORWARD`/`MASQUERADE` rules for the same bridge
  cannot accept what this table drops on a real Docker endpoint. That ordering
  is still the prerequisite the *Correction after empirical testing* section
  names, and it still needs a root-capable Docker host.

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
  proven on a real Docker endpoint** — the recorded evidence is unit-level with a
  scripted runner, plus a ruleset load and a packet-level probe inside
  `unshare -rn`/`unshare -rmn` (see *Defects found in review*). Neither of those
  touches a real Docker network, so it does not establish the ordering against
  Docker's own `FORWARD` rules.
- A revoked or excluded destination stops matching an accept rule, because the
  reply rule is scoped to the engagement bridge instead of accepting every
  established flow.
- The applied policy is no wider than the scope: per-entry ports, the port
  allow-list and exclusions are compiled the way `ScopeMatcher` decides them, and
  verification rejects an accept rule the scope does not authorize as well as a
  missing one.
- The default profile is unchanged. `isolated` remains the default and the
  recommended profile.
- **`scoped` originally provided no external egress.** It is strictly more
  restrictive than `isolated`: a runner cannot reach an out-of-scope address,
  and it also could not reach an authorized external one. This remains true
  for a runner that ignores proxy variables. ADR-0016 subsequently added a
  **scope-enforcing userspace proxy** path, so authorized external access is
  now possible *for tools that honour `HTTP_PROXY`/`HTTPS_PROXY`*. The runner
  still has no route and no capability, and a tool that ignores the proxy
  variables gets no egress at all. The proxy is HTTP/CONNECT-only: no SOCKS,
  no UDP, no raw TCP or ICMP, so even a cooperative `nmap -sU`, `nmap -sS`,
  `netexec`, or `impacket` workflow cannot use it. That is a capability gap,
  not a leak; see ADR-0016's limits.
- Hostname scopes stay advisory-only for `isolated` and are refused for `scoped`
  at creation time, not only in the generator.
- This is **not** yet a complete ADR-0003 layer 4. The open items are recorded in
  `docs/roadmap.md`: proof that Docker's own `FORWARD` rules cannot accept
  traffic this table drops on an egress-capable bridge (the current negative
  tests use `--internal`, where "blocked" is indistinguishable from "no
  route"), excluded-host and port-pin controls, and a packet-level host-bound
  bypass test.

## Alternatives considered

- **Proxy HTTP through the gateway.** Rejected by ADR-0003 as a *general*
  scope-enforcement mechanism: it fails for non-HTTP tools and does not cover
  raw sockets. ADR-0016 later adopted it for the narrower purpose it can
  serve — authorized HTTP/CONNECT egress for tools that honour the proxy
  variables — while keeping the runner routeless and capability-free. It does
  not replace network-layer enforcement for raw sockets.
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

