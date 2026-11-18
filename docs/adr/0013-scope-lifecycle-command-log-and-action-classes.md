# ADR-0013: Scope lifecycle, command log, and action classes

- Status: Accepted; implemented in M2/M3 with unit coverage. Not yet exercised
  against a real Docker endpoint; see *Verification*.
- Date: 2026-11-17
- Related: ADR-0002 (host-only data), ADR-0003 (scope enforcement layers),
  ADR-0012 (scoped network enforcement), ADR-0014 (transcripts, findings,
  retention)

## Context

Three gaps made the project's evidence weaker than its claims.

1. **The scope had no lifecycle.** It was a target list with no record of who
   authorised it, under which reference, for which window, and no way to tell a
   reviewed scope from one edited afterwards. A swapped `scope.json` was
   silently accepted by every read path.
2. **The evidence manifest had no provenance.** It proves a file existed with a
   given hash; it cannot say which authorised command produced it.
3. **"Manual-first, never autonomous exploitation" was a slogan.** Nothing in
   the execution path knew whether a command enumerated or exploited, so a
   future AI broker had no policy primitive to enforce a ceiling against.

The research that motivated this ADR is in
`docs/superpowers/` and `haibox-research/docs/technical-comparison.md`
(capability-level only; no third-party code was reused, and the Exegol family is
licence-incompatible with a competing product).

## Decision

### 1. The scope carries its own authorisation and is bound to the audit chain

`Scope` gains `engagement_id`, `authorized_by`, `authorization_ref`,
`not_before`, `expires`, and `created_at`, all optional so existing
engagements and unit fixtures keep loading.

`compute_scope_hash` hashes the whole scope document (entries and lifecycle).
The hash is recorded:

- in the engagement snapshot (`Engagement.scope_hash`), which detects a
  silently edited snapshot;
- in the `engagement.created` and `engagement.scope_changed` audit entries,
  which are hash-chained, and are therefore the authoritative copy.

On every path that can start or drive a runner (`container create|start|
restart`, `run`, `shell`, `up`, and `gui start|attach`, which drive an existing
runner), `EngagementManager.require_active_scope`
fails closed when the mounted scope differs from the snapshot, when the
snapshot has no frozen hash (a pre-binding engagement), when the hash differs
from the audit chain, when the engagement predates binding, or when the window
is not open.

Every path that can start an existing runner — `container start|restart` and
the implicit start inside `run`, `shell`, and `up` — re-runs the verification
(`ContainerRuntime.reverify_container`) first, because the policy is established
at creation and a scope re-bound while the runner was stopped would otherwise be
inherited by the next start. The adapter checks the container's managed label,
engagement, and *exact* network configuration before it applies any policy, so a
foreign container — or one attached to an extra network — can never cause an
nftables write, and it returns the container ID it inspected. `start`/`restart`
act on that ID rather than re-resolving the mutable name, so a name re-pointed
between the check and the start cannot separate what was verified from what
runs. The revalidation also takes the hash of the scope the CLI validated and
refuses if the file on disk no longer hashes to it: the adapter otherwise
reloads the scope itself, which would let a concurrent edit apply a policy for a
scope the engagement never attested. Creation takes the same hash, so the first
start applies the scope the CLI validated rather than a second read of the file,
and the implicit start uses the ID creation returned.

The mode check applies to every profile. `--network none` is refused unless the
container is actually in `none` mode: a container sharing another container's
network namespace (`container:<id>`) reports an empty network map, which would
otherwise look like the VLAN-less case while inheriting another container's
connectivity. The bridge is also compared by ID against the attachment recorded
in the same inspect payload, so a network re-created under the same name is not
mistaken for the one the runner is on. A scoped revalidation without the hash of
the validated scope is refused rather than applied.

**Residual:** the attachments of a running container can still be changed by
another process holding the Docker socket after the check and before the
policy write. Anyone with that access can also remove the container or the
policy, so this is stated rather than defended.

The audit chain is verified *before* its recorded hash is used, and only
entries for that engagement are considered. Reading the last matching hash
without checking the chain would let an appended or edited entry relocate the
authority the binding rests on. A broken chain refuses the scope instead of
reporting "not bound", because the two need different operator responses.

Read-only paths (`report`, `export`, `evidence`, `audit`) deliberately do not
enforce the window: evidence must stay reachable after an engagement closes.

`scope diff`/`scope edit` split additions and removals by kind — an added
exclusion and an added allowed entry both used to read as "added" — so a change
that narrows the scope cannot be mistaken for one that widens it.

`haibox scope binding` reports the state and exits 1; `haibox scope bind` is
the explicit re-attestation path. It still refuses a file that no longer
matches the snapshot, so a swapped scope must go through `scope edit`, which
shows a diff.

### 2. Every executed command is recorded twice

`commands.jsonl` is an append-only, hash-chained log beside `audit.jsonl`. Each
entry records the redacted argv, the action class, the scope decision, the exit
code, the duration, and the container. Each entry is back-linked from a
`command.executed` audit entry carrying the entry's id and hash.

Only one direction of link is stored (audit → command) because storing the
audit hash inside the command entry it describes would be circular.
`audit verify --engagement` checks both chains and every link: each command
must be referenced exactly once, each reference must resolve, and the
reference's command id, sequence, and engagement must agree with the command
row it names (a correct hash next to the wrong id would otherwise resolve).
`command.executed` rows written before the command log existed carry neither a
hash nor an id; they are history rather than broken links, and are skipped.

`redact_args` gained positional handling so `--password hunter2` redacts the
separate value token; per-string redaction alone leaked it. The argv parser and
the text patterns now share one flag-name list, an inline value is redacted
whole (including spaces), and a missing value does not swallow the following
flag. A positional credential (`-u user:pass`) is still not detected — the
helper errs toward over-redaction of flagged values, not toward parsing every
tool's syntax.

### 3. Action classes are declared, and `exploit` needs a human

`ActionClass` is `read_only`, `enumerate`, `vulnerability_check`, `exploit`.
`run` and `shell` take `--action-class` (default `enumerate`); `exploit`
requires an explicit confirmation that `--yes` cannot satisfy
(`ui.confirm_strict`), and the class is recorded in the command log. The manual lane may run any class; the
future broker (M4) is expected to enforce a ceiling with the same primitive.

### 4. argv target literals are gated, and the gate says what it cannot see

`run` checks unambiguous target literals — IP addresses, CIDRs, URLs,
`address:port` — against the scope and exits 3 on a violation. CIDRs need a
containing allowed network and are denied by any intersecting exclusion.
`host:port` is checked even when the host is a name, because a hostname cannot
match an IP/CIDR rule and so fails closed; hostnames are refused in the scope
file anyway (ADR-0012). Token shape cannot resolve every ambiguity: `image:tag`
is skipped (non-numeric suffix) while `report.txt:8080` is treated as a target
and denied, and the value of a credential flag is never treated as a target. A
bare hostname with no port is ambiguous with a file name (`out.txt`), so it is
still never auto-checked. The gate is documented as fail-closed on shape alone,
and `--skip-scope-check` is the audited escape hatch for a false refusal.

The value of a credential flag is never treated as a target, so a secret that
happens to look like an address cannot reach a scope decision or the command
log. `--check-only` evaluates the gate without running anything;
`--skip-scope-check` is an audited opt-out; the two are mutually exclusive,
since checking nothing and reporting success is worse than refusing the
combination. After the exploit confirmation and before execution the scope hash
is re-checked, so a scope changed between gate and exec cannot inherit the
earlier decision. This gate is advisory and deliberately narrow: the network
layer (ADR-0012) is the control that does not depend on argv.

## Consequences

- A scope is now evidence: it names its author, its reference, its window, and
  the exact content that was authorised.
- A finding, an evidence file, and a command can be linked end to end
  (ADR-0014), which is what makes a report defensible.
- `exploit` is enforceable rather than aspirational.
- The engagement snapshot gains two fields (`scope_hash`, `profile_hash`); old
  engagements load with empty values and are refused at runtime until
  re-attested with `scope bind`.
- Fail-closed `require_active_scope` means an engagement created before this
  change needs one explicit `haibox scope bind` before it can start a runner.
  That is intentional and recorded in the user guide.

## Limits

- The binding proves *what* was authorised and detects silent edits; it does
  not make the file tamper-proof. Anyone with write access to the host data
  directory can re-attest. The audit chain records that re-attestation.
- A scope file is a safety control, not legal authorisation.
- The argv gate cannot see targets passed via stdin, a config file, a wordlist,
  or a tool's own resolution logic.
- `scope_hash` covers the scope document only, not the tool inventory or the
  image digest; those are separate artifacts (ADR-0015).

## Verification

Unit tests (`make check`, 853 passed / 6 skipped, 2026-11-17) cover: creation
stamping and audit recording; hash changes on entry and window edits; expired
and not-yet-valid windows refused; tampered scope file and tampered snapshot
refused; a broken audit chain refusing the binding; a frozen hash with no
audit binding refused; unbound legacy engagement refused then bound; bind
refusing a drifted file and being idempotent; `validate_scope` preserving
lifecycle fields; the command-log chain, tamper detection, duplicate and
missing audit references; argv/CIDR gate cases including IPv6, exclusions, and
a hostname `host:port` that fails closed; revalidation refusing an extra network
attachment, a changed scope file, and returning the inspected ID; exploit
confirmation that `--yes`
cannot satisfy; `--check-only`; `--skip-scope-check`; the refusal of
`--check-only --skip-scope-check`; starting an existing scoped runner re-checking
its policy; and `gui start`/`attach` requiring a bound scope; `audit verify` covering the command log.

**Not verified:** none of this has run against a real Docker endpoint. The
gates are exercised through the fake runtime, and no integration test asserts
them yet. Do not describe scope enforcement as proven on a real endpoint.
