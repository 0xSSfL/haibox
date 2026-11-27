"""Engagement lifecycle and on-disk layout."""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import json
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, cast

import yaml
from pydantic import ValidationError as PydanticValidationError

from haibox.audit import AuditLog
from haibox.errors import EngagementError, ScopeError
from haibox.models import (
    Engagement,
    Healthcheck,
    NetworkMode,
    Profile,
    ResourceLimits,
    RuntimeSettings,
    Scope,
)
from haibox.paths import Paths, validate_engagement_id
from haibox.profiles import load_profile
from haibox.scope import (
    check_scope_window,
    compute_scope_hash,
    load_scope,
    scope_hash_matches,
    scope_to_json,
)
from haibox.sink import Sink
from haibox.utils.time import utc_now
from haibox.vault import Vault


def profile_hash(profile: Profile) -> str:
    """Hash the resolved profile so the snapshot can prove what ran."""

    payload = json.dumps(
        profile.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}-", suffix=".tmp", dir=str(path.parent))
    temp = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(path)
        path.chmod(mode)
    except OSError:
        temp.unlink(missing_ok=True)
        raise


class EngagementManager:
    """The engagement lifecycle.

    The vault and the sink are optional: without them the audit chain stays
    where it always was.  With them, every lifecycle event is written
    through the same chain writer the CLI uses, so the event also reaches
    the off-VM sink and a failed sink copy fails the command.
    """

    def __init__(
        self,
        paths: Paths,
        *,
        vault: Vault | None = None,
        sink: Sink | None = None,
    ) -> None:
        self.paths = paths
        self.vault = vault
        self.sink = sink

    # ------------------------------------------------------------------ create
    def create(
        self,
        engagement_id: str,
        *,
        name: str | None = None,
        profile_name: str | None = None,
        scope: Scope | None = None,
        image: str | None = None,
        cpus: float | None = None,
        memory: str | None = None,
        pids_limit: int | None = None,
        uid: int | None = None,
        gid: int | None = None,
        vpn_provider: str = "local",
        notes: str = "",
        healthcheck: Healthcheck | None = None,
        workspace_quota: str | None = None,
        egress_proxy: bool = False,
        egress_port: int = 3129,
        network_mode: str | None = None,
        authorized_by: str = "",
        authorization_ref: str = "",
        not_before: datetime | None = None,
        expires: datetime | None = None,
        set_current: bool = True,
    ) -> Engagement:
        self.paths.ensure()
        profile = load_profile(profile_name or "web-security", self.paths)
        if profile.status == "planned":
            raise EngagementError(f"profile {profile.name!r} is planned but not implemented yet")
        root = self.paths.engagement_dir(engagement_id)
        if root.exists():
            raise EngagementError(f"engagement already exists: {engagement_id}")

        resources = ResourceLimits(
            cpus=profile.resources.cpus if cpus is None else cpus,
            memory=profile.resources.memory if memory is None else memory,
            pids_limit=profile.resources.pids_limit if pids_limit is None else pids_limit,
            workspace_quota=(
                profile.resources.workspace_quota if workspace_quota is None else workspace_quota
            ),
        )
        runtime_uid = os.getuid() if uid is None else uid
        runtime_gid = os.getgid() if gid is None else gid
        if resources.workspace_quota:
            # Refuse the request up front instead of recording a limit that
            # nothing enforces.  See docs/roadmap.md (M2 open item).
            raise EngagementError(
                "a strict workspace quota is not enforced by this build: the workspace "
                "is a bind mount, so neither the Docker writable-layer quota nor a "
                "start-time size check bounds it during execution.  Remove "
                "--workspace-quota; strict enforcement is tracked as a release blocker "
                "in docs/roadmap.md"
            )
        # The profile decides the network shape unless the operator overrides
        # it explicitly.  The snapshot records the choice, so a later config
        # change never widens an existing engagement.
        if network_mode is not None and network_mode not in ("isolated", "scoped", "none"):
            raise EngagementError(f"unsupported network mode: {network_mode!r}")
        mode: NetworkMode = cast(NetworkMode, network_mode or profile.network)
        network_name = "none" if mode == "none" else f"haibox-{engagement_id}-net"
        environment = dict(profile.environment)
        if egress_proxy and mode != "scoped":
            raise EngagementError(
                f"the egress proxy needs the 'scoped' network; the engagement uses {mode!r}"
            )
        environment.update(
            {
                "HOME": "/workspace/.home",
                "XDG_CONFIG_HOME": "/workspace/.home/.config",
                "XDG_CACHE_HOME": "/workspace/.home/.cache",
                "TMPDIR": "/tmp",
                "HAIBOX_ENGAGEMENT": engagement_id,
                "HAIBOX_PROFILE": profile.name,
                "HAIBOX_SCOPE_FILE": "/etc/haibox/scope.json",
            }
        )
        if egress_proxy:
            # The runner has no route of its own: every request it makes has
            # to go through the proxy, which enforces the scope.
            environment.update(
                {
                    "HTTP_PROXY": f"http://haibox-egress-{engagement_id}:{egress_port}",
                    "HTTPS_PROXY": f"http://haibox-egress-{engagement_id}:{egress_port}",
                    "http_proxy": f"http://haibox-egress-{engagement_id}:{egress_port}",
                    "https_proxy": f"http://haibox-egress-{engagement_id}:{egress_port}",
                    "NO_PROXY": "",
                    "no_proxy": "",
                    "ALL_PROXY": "",
                    "all_proxy": "",
                }
            )
        now = utc_now()
        base_scope = scope or Scope()
        # Freeze the lifecycle once, at creation.  Everything the audit chain
        # covers is stamped here so a later edit is a new, visible scope rather
        # than a silent widening of the original one.
        stamped_scope = Scope.model_validate(
            {
                **base_scope.model_dump(),
                "engagement_id": base_scope.engagement_id or engagement_id,
                "created_at": base_scope.created_at or now,
                "authorized_by": base_scope.authorized_by or authorized_by,
                "authorization_ref": base_scope.authorization_ref or authorization_ref,
                "not_before": base_scope.not_before or not_before,
                "expires": base_scope.expires or expires,
            }
        )
        scope_hash = compute_scope_hash(stamped_scope)
        engagement = Engagement(
            id=engagement_id,
            name=(name or engagement_id).strip(),
            created_at=now,
            updated_at=now,
            owner=getpass.getuser(),
            profile=profile.name,
            image=image or profile.image,
            scope=stamped_scope,
            scope_hash=scope_hash,
            profile_hash=profile_hash(profile),
            runtime=RuntimeSettings(
                container_name=f"haibox-{engagement_id}",
                network_name=network_name,
                cpus=resources.cpus,
                memory=resources.memory,
                pids_limit=resources.pids_limit,
                uid=runtime_uid,
                gid=runtime_gid,
                network_mode=mode,
                capabilities=profile.capabilities,
                environment=environment,
                healthcheck=healthcheck if healthcheck is not None else profile.healthcheck,
                workspace_quota=resources.workspace_quota,
                egress_proxy=egress_proxy,
                egress_port=egress_port,
            ),
            vpn_provider=vpn_provider,
            notes=notes,
        )

        try:
            self._create_layout(engagement, profile)
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            raise

        try:
            self._audit(
                engagement.id,
                "engagement.created",
                {
                    "name": engagement.name,
                    "profile": engagement.profile,
                    "profile_hash": engagement.profile_hash,
                    "image": engagement.image,
                    "scope": engagement.scope.model_dump(mode="json"),
                    "scope_hash": engagement.scope_hash,
                    "network": engagement.runtime.network_mode,
                },
            )
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            raise

        if set_current:
            self.set_current(engagement.id)
        return engagement

    def _create_layout(self, engagement: Engagement, profile: Profile) -> None:
        root = self.paths.engagement_dir(engagement.id)
        root.mkdir(parents=True, exist_ok=False, mode=0o700)
        with contextlib.suppress(OSError):
            root.chmod(0o700)
        workspace = self.paths.workspace_dir(engagement.id)
        for path in (
            workspace,
            workspace / "notes",
            workspace / "scans",
            workspace / "loot",
            workspace / ".home",
            workspace / ".home" / ".config",
            workspace / ".home" / ".cache",
            self.paths.evidence_dir(engagement.id),
            self.paths.reports_dir(engagement.id),
        ):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                path.chmod(0o700)
        _atomic_write(
            self.paths.scope_file(engagement.id),
            scope_to_json(engagement.scope),
            0o600,
        )
        _atomic_write(
            self.paths.engagement_file(engagement.id),
            yaml.safe_dump(engagement.model_dump(mode="json"), sort_keys=False, allow_unicode=True),
            0o600,
        )

    # -------------------------------------------------------------------- read
    def load(self, engagement_id: str) -> Engagement:
        path = self.paths.engagement_file(engagement_id)
        if path.is_symlink():
            raise EngagementError(f"engagement file must not be a symbolic link: {path}")
        if not path.is_file():
            raise EngagementError(f"engagement not found: {engagement_id}")
        try:
            raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise EngagementError(f"cannot read engagement {engagement_id}: {exc}") from exc
        if not isinstance(raw, dict):
            raise EngagementError(f"engagement file is not a mapping: {path}")
        try:
            engagement = Engagement.model_validate(raw)
        except PydanticValidationError as exc:
            raise EngagementError(f"invalid engagement {engagement_id}: {exc}") from exc
        if engagement.scope_hash and not scope_hash_matches(
            engagement.scope, engagement.scope_hash
        ):
            raise EngagementError(
                f"engagement {engagement_id} has a scope snapshot that no longer matches "
                "its frozen hash; restore the file from an archive or re-attest it"
            )
        return engagement

    def scope(self, engagement_id: str) -> Scope:
        engagement = self.load(engagement_id)
        scope = load_scope(self.paths.scope_file(engagement_id))
        if engagement.scope_hash:
            matches = scope_hash_matches(scope, engagement.scope_hash)
        else:
            # Legacy engagement: no frozen hash, but the snapshot still holds the
            # scope that was created.  Compare against it rather than trusting
            # whatever the mounted file currently says.
            matches = compute_scope_hash(scope) == compute_scope_hash(engagement.scope)
        if not matches:
            raise ScopeError(
                f"the mounted scope file for {engagement_id} differs from the frozen "
                "snapshot; run 'haibox scope bind' only after reviewing the difference"
            )
        return scope

    def scope_binding(self, engagement_id: str) -> str | None:
        """Return the scope hash recorded in the engagement's audit chain.

        ``None`` means the engagement predates binding, which the runtime treats
        as a failure rather than as permission.
        """

        log = AuditLog(self.paths.engagement_audit_file(engagement_id))
        verification = log.verify()
        if not verification.valid:
            raise ScopeError(
                f"the audit chain for {engagement_id} is broken "
                f"({verification.error}); the scope cannot be trusted"
            )
        recorded: str | None = None
        for entry in log.read():
            if entry.get("event") not in ("engagement.created", "engagement.scope_changed"):
                continue
            if entry.get("engagement") != engagement_id:
                continue
            data = entry.get("data")
            if not isinstance(data, dict):
                continue
            value = data.get("scope_hash")
            if isinstance(value, str) and value:
                recorded = value
        return recorded

    def require_active_scope(
        self, engagement_id: str, *, now: datetime | None = None
    ) -> Scope:
        """Return the scope or refuse, fail closed.

        Used by every path that can start or drive a runner: the scope file
        must match the frozen snapshot, must match the hash in the audit chain,
        and its authorisation window must be open.  Read-only commands (report,
        export) deliberately do not call this, so evidence stays reachable
        after the engagement window closes.
        """

        engagement = self.load(engagement_id)
        scope = self.scope(engagement_id)
        window = check_scope_window(scope, now)
        if not window.active:
            raise ScopeError(f"refusing to use engagement {engagement_id}: {window.reason}")
        if not engagement.scope_hash:
            raise ScopeError(
                f"engagement {engagement_id} has no frozen scope hash; "
                "attest the current scope with 'haibox scope bind'"
            )
        recorded = self.scope_binding(engagement_id)
        actual = compute_scope_hash(scope)
        if recorded is None:
            raise ScopeError(
                f"engagement {engagement_id} has no scope hash in its audit chain; "
                "attest the current scope with 'haibox scope bind'"
            )
        if recorded != actual:
            raise ScopeError(
                f"the scope for {engagement_id} does not match the hash recorded in "
                "the audit chain; review it with 'haibox scope diff' before re-attesting"
            )
        return scope

    def list(self) -> list[Engagement]:
        if not self.paths.engagements_dir.is_dir():
            return []
        engagements: list[Engagement] = []
        for path in sorted(self.paths.engagements_dir.iterdir()):
            if not path.is_dir() or not (path / "engagement.yaml").is_file():
                continue
            # A leftover import staging directory (``.import-<id>``) is a valid
            # directory but not a valid identifier, so it must not be listed.
            try:
                validate_engagement_id(path.name)
            except EngagementError:
                continue
            engagements.append(self.load(path.name))
        return engagements

    def current(self) -> Engagement | None:
        path = self.paths.current_file
        if path.is_symlink():
            raise EngagementError(f"current engagement pointer must not be a symbolic link: {path}")
        if not path.is_file():
            return None
        try:
            engagement_id = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise EngagementError(f"cannot read current engagement pointer: {exc}") from exc
        if not engagement_id:
            return None
        return self.load(engagement_id)

    def resolve(self, engagement_id: str | None = None) -> Engagement:
        if engagement_id:
            return self.load(engagement_id)
        current = self.current()
        if current is not None:
            return current
        engagements = self.list()
        if len(engagements) == 1:
            return engagements[0]
        if not engagements:
            raise EngagementError("no engagement exists; create one with 'haibox engagement init'")
        raise EngagementError("no current engagement; use 'haibox engagement use <id>'")

    def set_current(self, engagement_id: str) -> None:
        self.load(engagement_id)
        _atomic_write(self.paths.current_file, f"{engagement_id}\n", 0o600)

    def clear_current(self, engagement_id: str) -> None:
        path = self.paths.current_file
        if not path.is_file():
            return
        try:
            current_id = path.read_text(encoding="utf-8").strip()
        except OSError:
            return
        if current_id == engagement_id:
            path.unlink(missing_ok=True)

    # ------------------------------------------------------------------- write
    def save(self, engagement: Engagement, *, touch: bool = True) -> None:
        if touch:
            engagement.updated_at = utc_now()
        _atomic_write(
            self.paths.engagement_file(engagement.id),
            yaml.safe_dump(engagement.model_dump(mode="json"), sort_keys=False, allow_unicode=True),
            0o600,
        )

    def set_scope(self, engagement_id: str, scope: Scope) -> Engagement:
        engagement = self.load(engagement_id)
        stamped = Scope.model_validate(
            {
                **scope.model_dump(),
                "engagement_id": scope.engagement_id or engagement_id,
                "created_at": scope.created_at or engagement.created_at,
            }
        )
        engagement.scope = stamped
        engagement.scope_hash = compute_scope_hash(stamped)
        self.save(engagement)
        _atomic_write(self.paths.scope_file(engagement_id), scope_to_json(stamped), 0o600)
        window = check_scope_window(stamped)
        self._audit(
            engagement_id,
            "engagement.scope_changed",
            {
                "scope": stamped.model_dump(mode="json"),
                "scope_hash": engagement.scope_hash,
                "window_open": window.active,
                "window_reason": window.reason,
            },
        )
        return engagement

    def archive(self, engagement_id: str) -> Engagement:
        engagement = self.load(engagement_id)
        if engagement.status == "archived":
            return engagement
        engagement.status = "archived"
        self.save(engagement)
        self.clear_current(engagement_id)
        self._audit(engagement_id, "engagement.archived", {"name": engagement.name})
        return engagement

    def destroy(self, engagement_id: str, *, force: bool = False) -> None:
        engagement = self.load(engagement_id)
        if engagement.status != "archived" and not force:
            raise EngagementError(
                "engagement is active; archive it first or pass --force to destroy it"
            )
        root = self.paths.engagement_dir(engagement_id)
        # The destruction record goes through the same vault- and sink-aware
        # writer every other lifecycle event uses.  It is written *before* the
        # directory is removed: a failed sink copy raises, so an engagement is
        # never deleted without the authoritative chains recording it.
        self._audit(
            engagement_id,
            "engagement.destroyed",
            {"name": engagement.name, "forced": force},
        )
        shutil.rmtree(root)
        self.clear_current(engagement_id)

    # ------------------------------------------------------------------- audit
    def _platform_log(self) -> AuditLog:
        return AuditLog(
            self.paths.platform_audit_file(),
            vault=self.vault,
            sink=self.sink,
            chain="platform",
        )

    def _audit(self, engagement_id: str, event: str, data: dict[str, Any]) -> None:
        AuditLog(
            self.paths.engagement_audit_file(engagement_id),
            vault=self.vault,
            sink=self.sink,
            chain=engagement_id,
        ).append(event, engagement=engagement_id, data=data)
        self._platform_log().append(event, engagement=engagement_id, data=data)
