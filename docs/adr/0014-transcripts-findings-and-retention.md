# ADR-0014: Transcripts, findings, usage, and retention

- Status: Accepted; implemented with unit coverage. Docker behaviour unverified.
- Date: 2026-11-17
- Related: ADR-0002 (host-only data), ADR-0013 (command log), ADR-0015 (image
  inventory)

## Context

ADR-0013 made a command traceable. Four workflow gaps remained:

1. Interactive output was not recorded anywhere, so the useful evidence from a
   shell session was lost — while recording it naively would copy secrets into
   a mounted directory.
2. The report had explicit empty `Findings`, `Timeline`, and `Recommendations`
   sections: a reader could not tell "nothing found" from "not implemented".
3. There was no way to answer "what is this engagement using on disk?" or
   "which old evidence can go?" without manual `du` and `rm`, and a manual `rm`
   leaves no audit trace.
4. Each readiness failure needed a different command to diagnose.

## Decision

### Transcripts are opt-in, redacted, and stored as evidence

`run --transcript` and `shell --transcript` wrap the command with `script`
inside the runner, writing to `/workspace/logs` (the only writable path). That
file is runner-controlled data: the runner can replace it with a link to any
host path the mount reaches. The host therefore treats it as untrusted input
rather than as a file to fix up:

0. open the log *directory* no-follow (removing and recreating a planted link
   entry, never its target), and keep that descriptor for every later step of
   that operation — the pre-recording sweep and the post-recording read each
   open their own verified descriptor, so a directory swapped in between is
   refused as empty rather than followed;
1. read the file relative to that descriptor through a no-follow open, and
   require a regular file;
2. redact the bytes in memory;
3. store exactly those bytes with `EvidenceStore.add_bytes`, tagged
   `transcript` and linked to the command;
4. unlink the workspace entry relative to the same descriptor.

Nothing rewrites the workspace inode, nothing reopens a path after the read, and
no step is taken relative to a path the runner can swap between calls. A planted link is
removed (its directory entry, not its target) and `transcript.failed` says why.

- Off by default: a transcript can capture secrets.
- `script -e` is required so the recorded command's exit code survives;
  `script -c` is fed a `shlex`-quoted argv, never a concatenated shell string.
- `script` is probed with a read-only `command -v` before the command is
  wrapped, so a missing recorder runs the command unrecorded and tells the
  operator, rather than running a wrapper that fails for its own reason.
- The workspace log directory is created before the recording starts, because
  the runner cannot create it and `script` would otherwise fail.
- A capture failure is audited (`transcript.failed`) and does not fail the
  command; capture also runs from a `finally`, so an interrupt or a failed audit
  write cannot leave the raw recording behind.
- Recordings are named with a random suffix *and reserved with `O_EXCL`* before
  the recorder starts, so two sessions in the same second cannot share a file
  and a runner that plants a link at the predictable name is detected as a
  collision (the retry picks a name it has not seen) instead of being followed.
  The stale sweep matches both that shape and the pre-reservation shape, so an
  interrupted session from an older build is still collected. A reserved name
  the recorder never wrote is not stored as an empty transcript, and the
  operator is told the recorder produced nothing.

**Residual:** reservation protects the create, not the recorder's own open.
`script` opens the pathname again after the host has closed the reserved
descriptor, so a runner that replaces the entry between those two operations
can make the recording appear somewhere else or not at all. Capture refuses a
symlink and reads only a regular file through a no-follow descriptor, so the
host is not redirected, but the recording can be lost or replaced by the very
process being recorded. A transcript remains untrusted data either way; losing
one is reported as `transcript.failed`, not hidden.
- If the host process is killed mid-session the raw file survives in the
  workspace; the next capture purges leftovers older than 24 hours through the
  directory descriptor (only names this module generates, only regular files). Until then the runner and the
  host can both read it, which is the residual window this design accepts.

### Findings are host-side records with traceable references

`finding.json` (via `haibox.findings.FindingStore`) holds findings with a
severity, a status, a free-text description and recommendation, a list of
evidence ids, and at most one command id. The CLI refuses an evidence id or a
command id that does not resolve at write time; a reference that becomes
unresolved later is marked in the report instead of crashing it.

Evidence manifest writes take an exclusive store lock and load the manifest
before the file is moved into place, so two concurrent captures cannot drop one
of the new entries and a read error cannot leave an unindexed file.

The report now renders:

- Findings sorted by severity, with the recommendation text;
- a Timeline derived only from recorded timestamps (evidence `added_at`,
  command-log `timestamp`, finding creation, audit events), capped at 200 rows,
  and stating the cap;
- `_No findings recorded._` / `_No activity recorded._` when the data is empty,
  so an empty section is never ambiguous with an unimplemented one.

The render no longer stamps the current time, so identical inputs produce
identical Markdown.

### Usage is measured; retention is a dry run unless applied

`engagement usage` reports workspace, evidence, reports, and both logs, and can
exit 1 over an optional `--max-workspace-gb`. It states plainly that no quota is
enforced: a real quota needs XFS project quotas or Docker storage options, which
this project does not configure on the host.

`evidence prune --older-than DAYS` lists candidates by default. With `--apply`
it requires confirmation, records `evidence.prune_started` with the candidates
(id, hash, size) **before** unlinking anything, and records `evidence.pruned` —
or `evidence.prune_failed` naming the entries that actually left — afterwards,
so a crash or a manifest failure mid-batch still distinguishes the plan from
what happened. A blank `--tag` is refused rather than silently widening the
selection to every entry, and an unparseable `added_at` is never a reason to
delete.

### One readiness command

`preflight` aggregates the environment (endpoint, daemon, profiles, disk) and
the engagement (scope entries, binding, window, audit chain, command log,
evidence manifest, findings manifest, image, workspace, optional size limit)
into one table and one exit code, with `--json` for scripts. `up` wraps
resolve-or-create, optional build, start, and shell, through the same validated
paths; it adds no privileged option.

## Consequences

- A report can show finding → evidence → command → timestamp, which is the
  property that makes it reviewable.
- Deleting evidence is auditable; "cleanup" no longer erases provenance
  silently.
- Transcript capture is available without making the default path leakier.
- `preflight` is now the single command to run when something is not working.

## Limits

- Redaction is pattern-based. A secret in an unusual shape (a positional
  `user:pass`, a bespoke token format) can survive a transcript.
- A transcript is still a copy of tool output; it is untrusted data, and nothing
  parses or executes it.
- Usage is a snapshot, not a monitor, and it is not a quota. It does not follow
  links: a symlink in the workspace is counted as an entry, not as the host
  bytes behind it.
- Retention has no scheduled sweep; it is operator-invoked.
- Timeline ordering uses recorded timestamps; a clock skew between the host and
  a container shows up as ordering, not as an error.
- The report states the command-log verdict next to the audit verdict, but a
  coordinated truncation of both chains is not detectable from the files alone.

## Verification

Unit tests cover script wrapping and quoting, idempotent redaction, evidence
linking and tags, refusal of a symlinked or non-regular transcript with the
target left intact, the missing-recorder path (including a probe that fails
because the container is gone), unresolved-reference marking,
severity ordering, empty-section wording, stale selection by age and tag,
dry-run versus applied pruning with the ordering of the two audit entries and
an empty tag refused, usage totals that ignore a linked host directory and a
symlinked area root, purge of a stale transcript without touching other files,
and the over-limit exit, and the preflight aggregation including a deliberately corrupt
findings manifest and a manifest that disappeared after an audited add.

**Not verified:** the `script` wrapper has not run inside a real image, so
whether the shipped images contain `script` and whether `-e`/`-c` behave as
expected on their util-linux version is unproven.
