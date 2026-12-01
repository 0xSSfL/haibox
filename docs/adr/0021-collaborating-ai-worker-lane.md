# ADR-0021: A collaborating AI worker lane inside one engagement

- Status: Proposed; design only, nothing implemented
- Date: 2026-12-01
- Related: ADR-0004 (defer AI and VPN), ADR-0011 (GUI in the existing runner),
  ADR-0012 (scoped enforcement), ADR-0013 (action classes), ADR-0019 (custom
  tools), ADR-0020 (restricted AI broker)
- Closes the design half of issue #24

## Context

Issue #24 proposes evaluating ARTEX (`BaaRai/ARTEX`) as an AI teammate that
runs alongside a human operator inside one authorized HAIBOX engagement. It is
explicitly a research and planning issue: it does not authorize implementation
and does not relax any security invariant.

Before writing this record the ARTEX tree was read at the commit the issue
cites, `65045efae642159eeef3be5536c262f096f4c08d`, plus `main` as of
2026-12-01 (`8f91643`). Several statements in the issue do not match that
source. They are corrected here because a design built on them would be built
on the wrong object.

### Verified corrections to the issue's ARTEX description

| Issue says | Source says at `65045ef` |
|---|---|
| No licence discussion | **AGPL-3.0.** `LICENSE` is the GNU Affero GPL v3. `go.mod` module is `github.com/Autumn-27/artex`, and the README describes this repository as a translated continuation of an upstream that is no longer public. |
| "No built-in auth", "CORS permissive for local dev" | `server/auth.go` is 616 lines and implements JWT auth (HS256, 7-day TTL, key at `keys/jwt.key`), plus a one-time `/setup` token and password change. The README documents `REST /api/*` with JWT auth and SSE. |
| HTTP service "expose 7331", `ServerHost`/`ServerPort` in `config/config.go` | No `7331` anywhere in the tree. `EXPOSE 8787 8788`; `config/config.go` is 224 lines and carries only PostgreSQL connection settings and `skill_dir` — no server bind config. Bind address is a CLI flag (`-addr :8787 -proxy :8788`) and compose defaults to `127.0.0.1:8787`/`127.0.0.1:8788`, not a wildcard. |
| `MaxIterations` 1..50 in `agent/worker.go` | No such symbol. The turn budget is `maxTurns` (`0 = unlimited`) on `Worker`, resolved per agent by `s.agentMaxTurns(...)`. The name and the 1..50 bound in the issue are not the shipped mechanism. |
| `egress/egress.go` enforces a domain allowlist | `egress` is a **rate/concurrency governor** (token bucket, jitter, per-host cap, 429/503 backoff, GET coalescing) for platform-owned HTTP requests. It contains no allowlist. Target-scope enforcement lives in `intercept` (`TargetDenied`, `TargetGateUnavailable`) and `guard`, and `guard/guard.go` records that the RoE authorization-scope mechanism was **removed** upstream. |
| `agent/assembly.go` assembles builtin shell/browser/HTTP/DB tools | The agent loop, tool interface, hooks, permissions and transcript are imported from `github.com/Autumn-27/norma` (`agentcore`, `harness`, `llm`, `permission`, `tool`, `transcript`). ARTEX's own `assembly.go` is 112 lines that select and decorate `norma` tools. The reusable engine is a **separate upstream dependency**, not ARTEX code. |

Two claims did hold: the published image has no `USER` directive (runs as
root), and the compose file mounts host data directories.

The practical consequence is that "reuse ARTEX" is not one decision. It is
three: reuse its AGPL-3.0 code (licence conflict, see below), reuse `norma` (a
separate dependency, also upstream), or reuse the *ideas* (planning loop, event
model, guard/hook boundary). This record chooses the third.

## Decision

Adopt a HAIBOX-native AI worker lane. No ARTEX source is vendored into this
repository, and no ARTEX service is run.

1. **HAIBOX stays the source of truth.** Engagement, scope, evidence, secrets,
   audit, and runtime remain HAIBOX's. The AI lane is a client of those, never
   an owner.

2. **Concept reuse only, no code.** The ideas worth borrowing are: a bounded
   per-task turn budget with an explicit wall-clock timeout; a
   pre-tool-call hook as the single place a policy is applied; a normalized
   per-task event stream; and treating tool output as untrusted input. Each is
   reimplemented in Python against the broker contract, where it is testable in
   this repository's gate. AGPL-3.0 code and an unpinned external Go engine do
   not enter an MIT project's tree.

3. **Two managed containers, one engagement.** The current invariant is "one
   engagement, one container". This record extends it deliberately: a second
   `ContainerSpec` may carry the role `ai-worker`, built by the same
   `from_engagement()` path, so it inherits every existing invariant (non-root,
   `--read-only`, `--cap-drop ALL`, `no-new-privileges`, no published ports, no
   host bind mounts beyond the workspace and scope file, managed label). The
   manual runner is not modified and the AI lane is not a privileged peer.

4. **Actor identity is explicit.** Containers gain a role label
   (`haibox.role=manual|ai-worker`) so audit entries, listings, and cleanup can
   attribute an action to a lane. The label is descriptive, not authorization:
   policy still comes from the broker.

5. **The channel is the broker socket, not an HTTP server.** The AI lane talks
   to the host over the ADR-0020 Unix socket with its own token. There is no
   `0.0.0.0` bind, no JWT service, no web UI, and no Docker socket. This is
   already built and unit-verified; the AI lane reuses it rather than adding a
   second transport.

6. **Workspace exchange is mediated, not shared-writable.** The two lanes do
   not share a writable mount. The AI lane writes into its own workspace; a
   finding or artifact enters the manual lane's evidence only through a broker
   operation that records actor, task id, scope decision, and digest. A shared
   writable mount would give the AI lane an unaudited path into the human's
   evidence, which is the one thing the issue is most concerned to prevent.

7. **Egress stays HAIBOX-owned and is a blocker, not an assumption.** The AI
   lane's network profile is the engagement's. Because `scoped` still provides
   no external egress at all (ADR-0012) and has no negative integration proof
   on a real endpoint, the first AI-lane milestone is restricted to
   `isolated` and `none`. Reaching authorized external targets is blocked on
   that work, and this record does not claim otherwise.

8. **Tool surface is default-deny and starts empty of danger.** The AI lane
   gets no MCP servers, no browser automation, and no shell tool in the first
   milestone. MCP is deferred behind its own threat analysis: a model choosing
   which server to start is a supply-chain decision, not a tool call.

## Why not the alternatives

- **Run ARTEX as-is beside HAIBOX** breaks the engagement truth model: its
  workspace and data directories are not engagement-scoped, its own audit is
  separate from HAIBOX's chain, and it would hold credentials outside the
  broker. Rejected.
- **Package a hardened ARTEX image** is the fastest route to a working loop and
  the most expensive to keep safe: it inherits root-by-default, an auth service
  HAIBOX does not need, and an AGPL-3.0 obligation on a distributed image. Kept
  only as a throwaway local spike if the planning loop needs de-risking, and
  never as a shipped image.
- **Time-slice the manual and AI roles in one container** avoids the topology
  question but destroys attribution: two actors would share one process
  identity, one workspace writer, and one network identity, so an audit entry
  could not say which lane acted. Rejected.

## Consequences

- The milestone's exit criterion is unchanged and still unmet: the AI cannot
  create a privileged container, publish a port, mount a host path, read a
  secret, or reach another engagement, and every action is attributable. Today
  that is true because there is no AI lane at all; this record says how it will
  stay true when there is one.
- The "one engagement, one container" wording in the architecture becomes "one
  engagement, one manual runner, and optionally one AI worker, each built by
  the same validated spec path". The isolation invariant is per-container and
  unchanged; only the cardinality changes.
- AGPL-3.0 is recorded as the reason code is not reused. If a future owner
  wants to vendor ARTEX or `norma`, that is a licensing decision with its own
  record, not a refactor.
- The AI lane adds a second token, a second container, and a second workspace
  per engagement. Quotas and cleanup must cover it before it ships; workspace
  quota is already refused as a release blocker (ADR-0016).
- **Not implemented and not claimed:** no AI worker image, no model adapter, no
  `run` handler, no role label, no mediated evidence import. This record is a
  design decision plus a corrected reading of the upstream, nothing more.
- The corrections above are worth acting on regardless of this decision: the
  issue's ARTEX section should be updated so a future reader does not plan
  against an authless `7331` service that does not exist.

## Blocking dependencies

These are tracked, not solved. Each one blocks a specific later phase, and none
is claimed as done:

1. **Controlled external egress for `scoped`** (ADR-0012). Blocks any AI action
   against a real external target. Needs the negative integration proof on a
   real Docker endpoint.
2. **Image scan gate is red for all six catalog images.** An AI worker image
   must arrive with its own manifest, verify/scan evidence, and a recorded gate
   decision before it can be called usable.
3. **Secret brokering for model credentials.** No raw provider key in worker
   env or config. Needs scoped lifetime and revocation, which does not exist
   yet.
4. **Workspace quota**, already refused as a release blocker (ADR-0016), now
   needs to cover two workspaces per engagement.
5. **`run` handler and model adapter** over the broker (ADR-0020). Deliberately
   absent until an AI runner image exists.
