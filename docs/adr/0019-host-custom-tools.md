# ADR-0019: Host-managed custom tools for every runner

- Status: Accepted
- Date: 2026-11-29
- Updated: 2026-12-01 — profile-scoped tools (see "Profile scope" below)
- Related: ADR-0002 (host-only data), ADR-0003 (scope), ADR-0011 (runner seam)

## Context

Exegol supports `my-resources`: an operator-owned host directory mounted into
containers at `/opt/my-resources`, with an optional setup script run through
`load_supported_setups.sh`. That is useful for carrying private scripts and
wordlists into any image. HAIBOX must offer the same capability category
without copying the implementation or weakening its runner invariants.

The runners are non-root, read-only, and deny-by-default. They must not receive
arbitrary host bind mounts from profiles or the CLI, and HAIBOX must not execute
untrusted operator files on the host during CLI commands.

## Decision

HAIBOX maintains a single host-only custom-tools directory:

- `<config_dir>/custom-tools/` with `bin/`, `share/`, and `custom-tools.yaml`;
- `haibox custom-tools init|add|list|remove|path|show|verify|check-reader`;
- a strict manifest (`api_version: haibox/v1`, `kind: CustomTools`) recording
  each tool name, `bin/<name>` path, optional description, SHA-256 digest, and
  optional `profiles` scope;
- `add` copies a regular host file into `bin/<name>` with mode `0755`; symlinks,
  files over 64 MiB, invalid names, duplicate names (unless `--force`), and
  paths outside `bin/` are refused;
- `verify` checks layout, symlinks, permissions, and digests; it never executes
  a tool or a setup script;
- a structurally broken directory is treated as unavailable, so no runner gets
  a partial or unverified mount.

When the directory is valid, `ContainerSpec.from_engagement()` adds a **fixed**
read-only bind mount at `/opt/haibox/custom-tools`, sets
`HAIBOX_CUSTOM_TOOLS=/opt/haibox/custom-tools`, and prepends
`/opt/haibox/custom-tools/bin` to `PATH`. When a profile sets `PATH`, the custom
bin is prepended to that value; otherwise HAIBOX prepends it to the standard
catalog PATH. The runner UID/GID must be able to traverse the directory and
read the mounted files; `container create` and `container up` call
`ensure_custom_tools_readable()` and fail closed before Docker create.

The CLI writes audit entries for initialization, add, and remove. `check-reader`,
`show`, and `verify` are read-only.

### Profile scope

A tool carries `profiles: [name, ...]`. An empty list means the tool is global,
which is what a manifest written before this field existed deserialises to, so
old manifests keep working unchanged. A non-empty list restricts the tool to
those profiles: `haibox custom-tools add tool --profile web-security`.

Scoping is implemented by **materialisation, not filtering**. Before a runner
is created, `materialize_profile_tools()` copies only the tools that profile may
see into `<config_dir>/custom-tools/rendered/<profile>/`, with a manifest naming
exactly those tools. That rendered directory is what gets mounted. The
consequences are deliberate:

- a tool scoped to another profile is not merely off `PATH`; its bytes are not
  in the mount, so the runner cannot reach it by absolute path either;
- a profile with no visible tools gets **no mount at all** and no `PATH` change,
  rather than an empty directory that implies a capability it does not have;
- the copy is content-addressed: an unchanged render is detected by comparing
  the rendered manifest and per-tool digests, so read-only commands that build a
  spec (for example `container logs`) do not rewrite the tree on every call;
- the render is built in a staging directory and moved into place, so a mount
  never observes a partial tree;
- `--profile` is validated against the profile catalog at add time. A typo would
  otherwise register a tool that no runner ever mounts while looking installed.

`container create` and `container up` also refuse to start when the tool
directory is *initialized but invalid*. Rendering fails closed by producing no
mount, which is right for the runner but wrong to do silently for the operator
who just added a tool; `require_custom_tools()` turns that case into an error.
An uninitialized directory is untouched by this gate.


## Why not Exegol's setup scripts

HAIBOX does not run `custom-tools/setup.sh` or any other user-provided script
on the host. Host execution would bypass the runner boundary and turn a data
provisioning command into arbitrary code execution with operator privileges.
Tools are expected to be self-contained; interpreters and shared libraries come
from the pinned runner image. The `share/` directory is available for data that
does not need to be executable.

## Consequences

- Every profile has the custom-tool capability, but a tool can be narrowed to
  named profiles. There is still no per-profile mount and no way to opt into
  additional host mounts.
- A tool that needs libraries or an interpreter not present in the image will
  not work; users must choose a suitable image rather than install on the host.
- The manifest digest detects accidental edits, not malicious replacement by a
  trusted host user. The host remains inside the trust boundary.
- The mount is read-only and the root filesystem remains read-only; tools
  cannot modify themselves or write into the mount. They retain only the
  runner's existing network and filesystem permissions.
- `rendered/<profile>/` is derived state. It is rebuilt when the manifest or a
  tool digest changes and can be deleted at any time; it holds copies, so a
  stale render can never widen a scope because the rendered manifest is
  compared before it is reused.
- Unit tests cover service validation, CLI audit, fail-closed behavior, profile
  filtering, render reuse, and the Docker `create` argument shape.
- A 2026-11-29 real-Docker check on `haibox/core:0.1.0` proved the read-only
  mount, the `PATH` prefix, the env var, and in-runner tool execution that
  matches the manifest digest; the first attempt exposed that post-create
  verification rejected the mount, which is now handled and tested.
- A 2026-12-01 real-Docker check proved profile scope end to end: a
  `web-security` runner saw and ran `webshell` and `shared` while
  `osintonly` was absent from the mount, an `osint` runner was the mirror
  image, and a write into the mount failed with "Read-only file system". The
  opt-in integration tests `test_custom_tools_are_mounted_read_only_and_on_path`
  and `test_a_tool_scoped_to_another_profile_is_absent_from_the_runner` encode
  those checks.
