# AGENTS.md — HAIBOX

HAIBOX is a Python 3.11+ Typer CLI plus a catalog of Docker pentest images.
The package and import name is **`haibox`**.

## Source of truth

- CLI entrypoint: `src/haibox/cli/app.py` (`haibox = "haibox.cli.app:main"`).
- Runtime seam: `src/haibox/runtime/base.py`; Docker adapter: `runtime/docker_cli.py`.
- Container shape: `src/haibox/runtime/spec.py` — deny-by-default, no flag pass-through.
- Built-in profiles: `src/haibox/data/profiles/`. The top-level `profiles/`
  directory is stale; do not edit it as the source of truth.
- Image definitions: `images/<name>/manifest.yaml` plus its `Dockerfile`.
- GUI session runtime: `src/haibox/gui/` (relay, session, credentials, spec);
  commands in `src/haibox/cli/gui_cmd.py`; decision in
  `docs/adr/0011-gui-session-in-existing-runner.md`.
- Architecture: `docs/architecture.md`; trust model: `docs/threat-model.md`;
  recorded results: `docs/verification-status.md`. Long-form program plans,
  POCs, and research live under `docs/superpowers/`; they are evidence, not
  source of truth.

## Commands

```bash
uv sync --locked --extra dev          # setup
make check                            # ruff -> mypy -> pytest
uv run pytest tests/unit/test_scope.py -q
uv run pytest -q -k <test_name>
uv run haibox info
uv run haibox doctor
```

- Development work uses the in-repo `.worktree/` directory, inside the project
  path; never use an external worktree path. Run `uv`, `make`, and tests from
  that worktree root; do not assume the primary checkout is on the active
  branch.
- Run Python/CLI commands through `uv run`; do not rely on a globally installed
  `haibox`.
- `make install` runs `uv sync --extra dev` without `--locked`; prefer the
  locked command for reproducible environments.
- `make check` is the local gate; no pull request runs it. There is no
  pre-commit config. Two workflows are checked in:
  `.github/workflows/pages.yml` builds the docs site (`mkdocs build --strict`)
  on every push to `main`, and `.github/workflows/release.yml` checks
  tag/version agreement, runs `make check`, and publishes on a `v*` tag.
  GitHub additionally runs CodeQL (default setup) and the Dependabot dependency
  graph from outside the repository, so a pull request does get a security
  scan — but still no test that runs the suite.
- The CLI expects a dedicated `haibox` Docker context and refuses `default`;
  Docker Engine 28+ is required for the isolated gateway mode.
- Root options such as `--json`, `--data-dir`, and `--config-dir` go before the
  subcommand (`uv run haibox --json info`).

## Testing quirks

- Unit tests must not require Docker; they use `tests/fakes.py::FakeRuntime`.
- CLI tests inject the fake via `AppContext.runtime_factory` or by patching
  `haibox.cli.context.DockerCli`. Use `tests.conftest.invoke` with
  `--data-dir`/`--config-dir` to isolate XDG state.
- Integration tests are opt-in and mutate real Docker state:
  `HAIBOX_RUN_INTEGRATION=1 uv run pytest -m integration -vv`.
- Integration prerequisites: a dedicated `haibox` Docker context (the
  `DockerSettings` default) or `HAIBOX_DOCKER_CONTEXT`; `HAIBOX_TEST_IMAGE`
  overrides the image. Do not enable these by default.
- `mypy` checks `src` only; tests are not type-checked. Ruff line length is 100.
- Runtime state is XDG (`~/.local/share/haibox`, `~/.config/haibox`); override
  with `HAIBOX_DATA_DIR` / `HAIBOX_CONFIG_DIR` or `--data-dir` / `--config-dir`.

## Security invariants

- Never add `privileged`, host `pid`/`ipc`/network, devices, published ports, or
  arbitrary host bind mounts. New runtime options belong in `ContainerSpec`
  with validation and tests.
- Host-only data (secrets, evidence, reports, audit) must never be mounted into
  a runner. Only `workspace/` is writable; the scope file is read-only.
- Destructive operations require the `haibox.managed=true` label. Engagement IDs
  are validated before any path is built.
- The default network profile is `isolated` (Docker isolated gateway mode). The
  legacy `internal` profile is removed; do not reintroduce it.
- `scoped` has structural enforcement, not full scope enforcement: the runner
  network is created `--internal` with Docker's `isolated` gateway mode, so a
  runner has no default route and no host-bound path; a per-engagement nftables
  table adds an `input` drop for host-bound traffic plus a `forward` allowlist
  that mirrors `ScopeMatcher` (per-entry ports and the port allow-list included,
  so the network layer is never wider than the matcher), and the listing is
  parsed and verified structurally before a runner starts. A hostname in the
  scope is refused at creation time. The gaps must be stated plainly in any
  claim: **`scoped` provides no external egress at all** (it is strictly more
  restrictive than the scope file), there is no policy gateway container (Docker
  cannot make a container the IPAM gateway), and no negative integration test has
  run against a real Docker endpoint — so Docker's own `FORWARD`/`MASQUERADE`
  rules are not yet proven unable to accept what the engagement table drops.
  Real `nft` evidence exists from `unshare -rn` (ruleset load + read-back) and a
  packet-level probe in `unshare -rmn`; neither touches Docker. See ADR-0012. Do
  not claim network-enforced scope on a real endpoint until those tests exist and
  pass.
- Every state-changing command needs an audit entry and a test. Do not claim a
  feature works until it has run against a real Docker endpoint and the result
  is recorded in `README.md` and `docs/verification-status.md`.
- Do not modify the Docker daemon, host firewall, SELinux policy, or unrelated
  host services. Use the CLI for container/network cleanup so managed-label
  checks and audit entries run.

## Image workflow

- `manifest.yaml` is the source of truth for the base digest, Debian snapshot,
  build args, tool versions, `depends_on`, and verify commands. Update it and
  the Dockerfile together.
- Seven images exist: the six catalog variants `core`, `network-security`,
  `web-security`, `ad-security`, `osint`, `full`, plus the experimental `gui`
  image. Local tags are `haibox/<name>:0.1.0`.
- Image versions are independent of the application version. The six catalog
  images stayed at `0.1.0` across the `0.1.1` and `0.2.0` application
  releases, so a remediation does not have to move the image version. Bump an
  image version only in a change that rebuilds the whole catalog, and update
  every reference to that tag in the same change: the `BASE_IMAGE` build args
  of the dependent images, the digest table in `docs/image-catalog.md`, and
  the scan baselines.
- `uv run haibox image build <name>` builds `depends_on` first. Add
  `--reuse-dependencies` to avoid rebuilding an already-scanned base; rebuilding
  changes the digest and invalidates scan evidence.
- `image verify` runs manifest commands as uid `65534` with no network.
  `image scan` uses Trivy then Grype, fails when neither scanner can prove OS
  package coverage, and exits 1 on HIGH/CRITICAL findings or a report whose exit
  code contradicts its contents.
- All six catalog images have recorded Trivy baselines in
  `docs/image-catalog.md`, and a recorded gate decision exists for every one.
  Each still has unresolved HIGH/CRITICAL findings, so no catalog image is
  scan-clean and the release gate stays red; `docs/image-catalog.md` and
  `docs/image-validation.md` are authoritative, and both cover all six catalog
  images plus `gui`.
- `gui` is the only image with a green scan (0 HIGH/CRITICAL, exit 0), and it is
  green only through the Grype fallback because Trivy cannot scan Fedora. Its
  base is a pre-release Fedora snapshot, so the manifest `status` stays
  `experimental`. `gui_enabled()` in `src/haibox/cli/gui_cmd.py` gates
  `gui start`/`attach` on `status: active`, so promoting the manifest is the
  owner decision that ships the GUI; do not flip it to make a test or demo pass.
  Do not describe the six catalog images as scan-clean because `gui` is.
- Do not add `--ignore-unfixed`, global ignores, or suppress package/Go-module
  findings. `web-security`, `osint`, and `full` have scoped
  `images/*/trivyignore.yaml` files only for the pinned Nuclei secret fixtures;
  prove they stay path/rule scoped with
  `scripts/verify-trivy-suppressions.sh` (needs `jq`, and honours `TRIVY_BIN`).
- Keep `GOMAXPROCS=2` and `-p=2` in Go build layers and keep apt layers split;
  BuildKit has previously exceeded 6 GB RSS. Do not bump the Debian snapshot or
  base digest without updating the manifest and validation docs.
- The image catalog resolves `images/` from the source checkout; set
  `HAIBOX_IMAGES_DIR` when running from another location.

## Docs and commits

- Trust-boundary or invariant changes require `docs/architecture.md`,
  `docs/threat-model.md`, and an ADR under `docs/adr/`.
- Record verification in `docs/verification-status.md` and
  `docs/image-validation.md`; update `docs/roadmap.md` for milestone state,
  `docs/image-catalog.md` for image facts, and `docs/user-guide.md` for
  user-facing commands.
- Use Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), one
  focused change per commit.

## PR workflow

After a feature or fix is complete and `make check` passes:

1. Branch from `main` (for example `feat/<short-name>`); do not commit feature
   work directly to `main`.
2. Commit with Conventional Commits and push the branch to `origin`.
3. Open a PR against `main`:
   `gh pr create --base main --head <branch> --title "<type>: <summary>" --body-file <file>`.
4. The PR description must be clean and include:
   - a short summary of the behaviour change and why it is needed;
   - affected modules and paths;
   - verification commands and results (`make check`, integration tests, image
     build/verify/scan where relevant);
   - a task checklist using `- [x]` for completed work and `- [ ]` for
     follow-ups;
   - links to the relevant ADR or issue.
5. Test everything before merging: run `make check` (and the relevant
   integration, image, or docs commands) against the final branch, not just the
   state you started from.
6. **Merge the PR yourself once the checks pass.** The owner does not merge for
   you: opening a green PR and stopping is an unfinished task. Merge with
   `gh pr merge <number> --merge`, which matches the repository history (every
   merged PR is a two-parent merge commit), then confirm `main` is updated.
   Never merge unverified or failing work, and never merge with a failing or
   missing required check.

### Parallel work with subagents

When a task has independent pieces, dispatch subagents to work them in parallel
instead of serializing everything in the main thread:

- split the work into pieces that do not touch the same files, and give each
  subagent one piece with explicit scope;
- keep read-only investigation (mapping call sites, reviewing a diff, hunting
  for bypasses) on the read-only agent so it cannot race your edits;
- do not let two subagents edit the same file at once;
- verify each subagent's claims yourself before trusting them — a report is
  evidence, not proof;
- run the full check gate once, after every piece has landed, not per piece.

## Releasing

The `Protect main` ruleset rejects a direct push to `main`, so every change to
`main` — including a version bump — has to arrive through a pull request.
Bump the version inside the pull request that ships the change, as `v0.1.1`
did, instead of opening a separate release pull request.

```bash
# in the feature branch
# edit pyproject.toml and src/haibox/version.py to the new version, then
uv lock                                    # refresh the project entry
```

After the pull request is merged, tag the merge commit on `main` and push the
tag. The release workflow checks that the tag matches the project version, runs
the check gate, builds the wheel and sdist, and publishes the GitHub release.

```bash
git tag -a vX.Y.Z <merge-commit> -m "HAIBOX X.Y.Z"
git push origin vX.Y.Z
```

