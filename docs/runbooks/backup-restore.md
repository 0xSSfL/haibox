# Backup and restore of host-side state

HAIBOX keeps everything that matters on the host, under the data directory
(`~/.local/share/haibox` by default, or `HAIBOX_DATA_DIR` / `--data-dir`). The
runner owns nothing durable: only `workspace/` is writable and it lives on the
host too.

Two things are easy to get wrong:

- a backup that restores but no longer verifies;
- a backup that silently contains plaintext secrets.

`haibox engagement export` exists for exactly this. It writes a tar.gz whose
manifest records every member's size and SHA-256 and the head of the audit
chain, and `import` refuses anything that does not verify.

## What is and is not in an archive

Included: `engagement.yaml`, `scope.json`, `audit.jsonl`, `workspace/`,
`evidence/`, `reports/`.

Excluded by default: `secrets.json`. Secrets are host-only, plaintext data. Add
`--with-secrets` when the archive stays on a medium you trust, and treat the
result as a credential.

The export never includes the container or the Docker network. They are
recreated from the engagement snapshot and the image reference, so a restore
does not depend on any runtime state.

## Taking a backup

```bash
# 1. Verify the host-side stores before you copy them.
uv run haibox evidence verify --engagement demo
uv run haibox audit verify --engagement demo

# 2. Confirm the scope file still matches the frozen snapshot.
uv run haibox scope validate demo

# 3. Export to a path outside the data directory (a mounted disk, an offline
#    medium) and record the printed SHA-256.
uv run haibox engagement export demo -o /media/backup/demo.tar.gz
```

Archives are written `0600`. Copy them off the machine and keep the printed
SHA-256 with them; you will need it in step 3 below.

Do not copy the data directory with `cp` while a container is running: the
audit log is append-only and a half-written line fails verification.

## Restoring

A restore never touches the Docker runtime. Recreate the runner afterwards,
which re-applies the deny-by-default shape from the engagement snapshot.

```bash
# 1. Verify the checksum you recorded at export time.
sha256sum /media/backup/demo.tar.gz

# 2. Verify the archive itself: manifest, every member hash, and the audit chain.
uv run haibox engagement import /media/backup/demo.tar.gz --check

# 3. Restore. Same id (default) or a new one with --as.
uv run haibox engagement import /media/backup/demo.tar.gz
uv run haibox engagement import /media/backup/demo.tar.gz --as demo-restored
```

Import refuses an id that already exists unless you pass `--force`, and only
removes that engagement directory after the archive has fully verified.

## After a restore

```bash
# 1. Confirm both host-side stores survived.  Keep --engagement on the audit
#    check: a bare `audit verify` checks the platform log, not this chain.
uv run haibox evidence verify --engagement demo
uv run haibox audit verify --engagement demo

# 2. Confirm the scope is still the one you shipped.
uv run haibox scope validate demo

# 3. Recreate the runtime and check the shape.
uv run haibox container create demo
uv run haibox container stats demo
```

If any verification fails, do not start the container. A restore that does not
verify is worse than no restore, because it looks authoritative.

## What an archive does not protect against

- **Host compromise.** The audit chain is tamper-evident, not tamper-proof: an
  attacker with write access to the data directory can rewrite the whole chain
  and re-export a consistent archive. Off-machine copies are what give the
  chain its value.
- **Secrets at rest.** `--with-secrets` writes the secret store as it is:
  plaintext. An archive with secrets needs the same protection as the data
  directory.
- **Runtime state.** A restored engagement has no container and no network. A
  still-existing container from the old engagement is not reconciled; if one
  exists, remove it with `haibox container rm` before creating the replacement.
