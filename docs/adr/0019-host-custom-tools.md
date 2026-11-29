# ADR-0019: Host-managed custom tools for every runner

- Status: Accepted
- Date: 2026-11-29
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
- `haibox custom-tools init|add|list|remove|path|verify|check-reader`;
- a strict manifest (`api_version: haibox/v1`, `kind: CustomTools`) recording
  each tool name, `bin/<name>` path, optional description, and SHA-256 digest;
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

The CLI writes audit entries for initialization, add, and remove. `check-reader` and `verify` are read-only.

## Why not Exegol's setup scripts

HAIBOX does not run `custom-tools/setup.sh` or any other user-provided script
on the host. Host execution would bypass the runner boundary and turn a data
provisioning command into arbitrary code execution with operator privileges.
Tools are expected to be self-contained; interpreters and shared libraries come
from the pinned runner image. The `share/` directory is available for data that
does not need to be executable.

## Consequences

- Every profile gains the same custom-tool capability. There is no per-profile
  custom-tools flag and no way to opt into additional host mounts.
- A tool that needs libraries or an interpreter not present in the image will
  not work; users must choose a suitable image rather than install on the host.
- The manifest digest detects accidental edits, not malicious replacement by a
  trusted host user. The host remains inside the trust boundary.
- The mount is read-only and the root filesystem remains read-only; tools
  cannot modify themselves or write into the mount. They retain only the
  runner's existing network and filesystem permissions.
- Unit tests cover service validation, CLI audit, fail-closed behavior, the
  Docker `create` argument shape, and post-create verification with the
  scripted runtime. A 2026-11-29 real-Docker check on `haibox/core:0.1.0` proved
  the read-only mount, the `PATH` prefix, the env var, and in-runner tool
  execution that matches the manifest digest; the first attempt exposed that
  post-create verification rejected the mount, which is now handled and tested.
