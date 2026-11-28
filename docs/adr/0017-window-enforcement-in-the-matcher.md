# ADR-0017: Enforce the scope window in the matcher, not only in runner gates

- Status: Accepted; implemented and unit-verified 2026-11-28
- Date: 2026-11-28
- Related: ADR-0013 (scope lifecycle), ADR-0012 (scoped network enforcement),
  ADR-0016 (egress proxy)

## Context

ADR-0013 added `not_before` and `expires` and introduced
`EngagementManager.require_active_scope()`. That method is called from every
path that can start or drive a runner (`container`, `execution`, `gui`,
`preflight`), so a closed window did stop a runner from starting.

Two other paths were left ungated:

1. **`ScopeMatcher.check()`** — `scope check` is documented to gate a script
   "the same way the runtime gates a container". Against a scope expired in
   2020 it answered:

   ```
   scope check 10.0.0.5 --engagement m1
   → allowed 10.0.0.5 — matched allowed rule '10.0.0.0/24'
   ```

   A script that uses this command as its authority therefore acted on an
   engagement that the platform itself refused to run. Reporting "allowed"
   here is worse than having no check at all.

2. **`network_rules()`** — the compiler that feeds the nftables allowlist
   ignored the window entirely, producing a complete allowlist for an expired
   scope. Returning an *empty* allowlist would not be a fix: an empty scope is
   a normal fail-closed state that callers are entitled to treat as a valid,
   if useless, engagement. "No longer authorised" is a different fact and
   must be an error.

The egress proxy builds `ScopeRules` directly from the on-disk JSON without
pydantic, so fixing only the platform-side matcher would leave the proxy
forwarding traffic for an expired engagement.

## Decision

`ScopeRules` gains an optional `window_problem: str | None`. A closed window is
a reason string, not a datetime pair: the proxy container imports the matcher
without the platform's data model, and a refusal has to explain itself.

- `ScopeMatcher(scope, now=...)` computes the problem from the model and passes
  it into the rules. `TargetMatcher.check()` denies before consulting the
  allowlist or exclusions, so the reason names the real cause: reporting
  "excluded by rule X" for an expired engagement would be misleading.
- `ScopeRules.from_mapping()` evaluates the same window from raw JSON. A naive
  or malformed timestamp is refused, matching the model's rule that an
  authorisation window two readers interpret differently is not a window.
- `network_rules()` raises `ScopeError` on a closed window rather than
  returning rules.
- `now` is injectable at all three seams so tests do not depend on the wall
  clock.

A scope with no window still behaves exactly as before. Every scope written
before ADR-0013 stays valid.

### Bracket strictness

The same change introduces `strip_brackets()` in `haibox.matching`. The old
`strip("[]")` deleted any number of bracket characters from either end:
`[2001:db8::1:443` (a missing `]`) was normalised to `2001:db8::1:443`, a
different address allowed on every port, while `classify_entry` refused the
same entry as unenforceable. A bracket surviving `parse_target`'s matched-pair
handling is now refused at all four former `strip` sites, including the egress
proxy's CONNECT path.

### Credential redaction

`-u`, `-U`, `--user`, `--username`, and `--login` and their inline forms now
redact their values. `-p` is deliberately **not** redacted because it means
"port" in nmap, ssh, and nc; a `netexec ... -p <password>` invocation still
leaks its password and that residual is stated in `docs/architecture.md`.
Over-redacting an ambiguous flag would hide legitimate evidence from every
command log entry.

### nftables listing parser

`_parse_priority` now recognises every nft base family (`filter`, `srcnat`,
`dstnat`, `mangle`, `security`, `raw`, `output`) with signed or unsigned
offsets, and `masquerade` is recognised as a verdict. Neither changes the
engagement table, which still emits filter rules only; both remove a latent
trap where a nat listing silently parsed into an unusable form.

## Consequences

- `scope check` now agrees with `container start`: an expired engagement
  denies every target, with the reason visible in the output and the audit
  entry.
- No nftables allowlist is compiled from an expired or not-yet-valid scope.
- The proxy cannot keep forwarding for an engagement the platform has refused
  to start, even when its scope file is read outside the platform.
- A bracket typo is refused rather than silently turned into a different
  destination, so the scope file records only what the operator wrote.
- Historical scope files without a window are unaffected.

## Limits

- This is not a background timer. A policy already loaded keeps its rules
  until the engagement is restarted or the policy is re-applied. ADR-0016
  restarts the proxy on a scope edit; expiry alone does not flush a loaded
  table.
- The window reason is a string carried in plain rules data. A caller that
  constructs `ScopeRules` by hand can omit it and bypass the check; every
  HAIBOX path uses the constructors defined here, but this is not a
  cryptographic binding.
- Redaction is heuristic by nature. New credential-bearing flags need to be
  added to the shared name list; `-p` remains a known gap.
- The nftables parser changes were verified by unit tests against literal
  priority spellings, not by loading a nat table into a kernel. No nat-chain
  verification is implemented yet.
