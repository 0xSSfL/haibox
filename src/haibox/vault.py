"""The `haibox-vault` identity that owns secrets and audit state.

ADR-0002 recorded the MVP gap: the secret store and the audit log live in the
operator's own directories, owned by the same account a runner normally uses.
Anything that runs as that uid on the host can read them.

This module closes the gap with a *numeric* identity instead of a system
account.  HAIBOX does not manage host users, and provisioning one needs root,
so the operator creates the identity once (``haibox vault init`` plus a
``chown`` performed by an administrator, or by running the CLI as that
identity) and HAIBOX then refuses to read or write vault state that the
identity does not own.

The identity is deliberately not a magic constant: it is configured, so an
operator can bind it to an existing service account.  The default uid/gid
pair (65532) is the conventional "non-root nobody" id and is only a
starting point.

When the vault is not configured the platform keeps the previous behaviour
(operator-owned state) and :meth:`Vault.status` reports the vault as
unprovisioned, so a workstation install still works without an administrator.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from haibox.errors import VaultError
from haibox.models import VaultSettings
from haibox.paths import Paths, VaultPaths

DEFAULT_VAULT_UID = 65532
DEFAULT_VAULT_GID = 65532

#: Files and directories inside the vault must not be reachable by group or
#: other, and must not be reachable by the uid a runner uses.
_PRIVATE_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600


@dataclass(frozen=True)
class VaultIdentity:
    """The numeric owner of the vault."""

    uid: int
    gid: int
    name: str = "haibox-vault"

    def describe(self) -> str:
        return f"{self.name} (uid {self.uid}, gid {self.gid})"


@dataclass(frozen=True)
class VaultStatus:
    """The observed state of the vault directory."""

    path: Path
    identity: VaultIdentity | None
    exists: bool
    owner_uid: int
    owner_gid: int
    mode: int
    problems: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()

    @property
    def configured(self) -> bool:
        return self.identity is not None

    @property
    def provisioned(self) -> bool:
        return self.configured and self.exists and not self.problems

    def describe(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "identity": self.identity.describe() if self.identity else None,
            "configured": self.configured,
            "exists": self.exists,
            "owner_uid": self.owner_uid,
            "owner_gid": self.owner_gid,
            "mode": f"{self.mode:04o}" if self.exists else None,
            "provisioned": self.provisioned,
            "problems": list(self.problems),
            "warnings": list(self.warnings),
            "actions": list(self.actions),
        }


def vault_paths(paths: Paths, settings: VaultSettings | None) -> VaultPaths | None:
    """Build the vault layout description from the configuration."""

    if settings is None:
        return None
    if settings.uid == 0 or settings.gid == 0:
        return None
    root = Path(settings.path) if settings.path else paths.vault_dir
    return VaultPaths(
        root=root,
        uid=settings.uid,
        gid=settings.gid,
        name=settings.name or "haibox-vault",
    )


class Vault:
    """Check and provision the vault storage for secrets and audit state."""

    def __init__(self, paths: Paths, *, runner_uid: int | None = None) -> None:
        self.paths = paths
        self.runner_uid = runner_uid
        self.identity = self._identity()

    # ------------------------------------------------------------------ paths

    def _identity(self) -> VaultIdentity | None:
        vault = self.paths.vault
        if vault is None or not vault.enabled:
            return None
        return VaultIdentity(uid=vault.uid, gid=vault.gid, name=vault.name)

    @property
    def configured(self) -> bool:
        return self.identity is not None

    @property
    def root(self) -> Path:
        """Where the vault would live.

        Without a configured identity this is the default location, so the
        status command can report what an operator would have to set up.
        """

        vault = self.paths.vault
        if vault is None:
            return self.paths.vault_dir
        return vault.root

    def secrets_dir(self) -> Path:
        return self.root / "secrets"

    def audit_dir(self) -> Path:
        return self.root / "audit"

    def legacy_secrets_file(self, engagement_id: str) -> Path:
        """The operator-owned secret store of an engagement."""

        return self.paths.engagement_dir(engagement_id) / "secrets.json"

    def legacy_audit_file(self, engagement_id: str | None) -> Path:
        """The operator-owned audit chain of an engagement or the platform."""

        if engagement_id:
            return self.paths.engagement_dir(engagement_id) / "audit.jsonl"
        return self.paths.logs_dir / "audit.jsonl"

    # ----------------------------------------------------------------- status

    def status(self) -> VaultStatus:
        identity = self.identity
        root = self.root
        problems: list[str] = []
        warnings: list[str] = []
        actions: list[str] = []

        if identity is None:
            problems.append(
                "the vault identity is not configured; set vault.uid and vault.gid in "
                "the configuration (or leave them at 0 to keep operator-owned state)"
            )

        exists = root.is_dir()
        owner_uid = -1
        owner_gid = -1
        mode = 0
        if root.is_symlink():
            problems.append(f"{root} is a symbolic link")
        elif exists:
            stat = root.stat()
            owner_uid = stat.st_uid
            owner_gid = stat.st_gid
            mode = stat.st_mode & 0o777
            if identity is not None:
                if owner_uid != identity.uid:
                    problems.append(
                        f"{root} is owned by {owner_uid}:{owner_gid}, not by the vault "
                        f"identity {identity.uid}:{identity.gid}"
                    )
                if mode & 0o077:
                    problems.append(
                        f"{root} has mode {mode:04o}; the vault must not be reachable "
                        "by group or other"
                    )
                if self.runner_uid is not None and self.runner_uid == identity.uid:
                    # Not fatal: on a single-account workstation there is no
                    # other identity to use, and refusing would make the vault
                    # unusable.  The boundary is weak, so it is reported.
                    warnings.append(
                        f"the vault identity uses uid {identity.uid}, which is the same "
                        "uid the runner uses; a runner process on the host could read it"
                    )
        else:
            problems.append(f"{root} does not exist")
            if identity is not None:
                actions.append(
                    f"mkdir -p {root} && chown -R {identity.uid}:{identity.gid} {root}"
                )

        return VaultStatus(
            path=root,
            identity=identity,
            exists=exists,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
            mode=mode,
            problems=tuple(problems),
            warnings=tuple(warnings),
            actions=tuple(actions),
        )

    def require(self) -> VaultStatus:
        """Return the status, or refuse when the vault is not usable."""

        status = self.status()
        if not status.configured:
            return status
        if status.problems:
            identity = status.identity
            described = identity.describe() if identity else "vault"
            raise VaultError(f"the {described} is not usable: {'; '.join(status.problems)}")
        return status

    # ------------------------------------------------------------ provisioning

    def initialise(self) -> VaultStatus:
        """Create the vault layout and hand it to the vault identity.

        The directories are created with mode 0700.  When the process runs as
        root the ownership is set directly; otherwise the operator is told the
        exact command an administrator has to run, because HAIBOX does not
        manage host accounts.
        """

        if not self.configured:
            raise VaultError(
                "the vault identity is not configured; set vault.uid and vault.gid "
                "in the configuration first"
            )
        identity = self.identity
        assert identity is not None
        root = self.root
        if root.is_symlink():
            raise VaultError(f"the vault path must not be a symbolic link: {root}")
        for directory in (root, self.secrets_dir(), self.audit_dir()):
            directory.mkdir(parents=True, exist_ok=True, mode=_PRIVATE_MODE)
            directory.chmod(_PRIVATE_MODE)
        if os.geteuid() == 0:
            for directory in (root, self.secrets_dir(), self.audit_dir()):
                os.chown(directory, identity.uid, identity.gid)
        else:
            for directory in (root, self.secrets_dir(), self.audit_dir()):
                stat = directory.stat()
                if stat.st_uid != identity.uid:
                    raise VaultError(
                        f"{directory} is owned by {stat.st_uid}, not by the vault "
                        f"identity {identity.uid}; an administrator has to run "
                        f"'chown -R {identity.uid}:{identity.gid} {root}' "
                        f"(running as uid {os.geteuid()})"
                    )
        return self.status()

    # ----------------------------------------------------------------- access

    def require_access(self, path: Path) -> None:
        """Refuse to touch vault state the identity does not own.

        The check runs before every read and write of a vault file, so a
        mis-provisioned vault fails closed instead of silently degrading to
        operator-owned state.
        """

        if not self.configured:
            return
        identity = self.identity
        assert identity is not None
        parent = path.parent
        if parent.is_symlink():
            raise VaultError(f"the vault directory must not be a symbolic link: {parent}")
        if not parent.is_dir():
            raise VaultError(f"the vault directory does not exist: {parent}")
        stat = parent.stat()
        if stat.st_uid != identity.uid:
            raise VaultError(
                f"{parent} is owned by {stat.st_uid}:{stat.st_gid}, not by the vault "
                f"identity {identity.uid}:{identity.gid}; run the command as the vault "
                "identity or fix the ownership"
            )
        if stat.st_mode & 0o077:
            raise VaultError(
                f"{parent} has mode {stat.st_mode & 0o777:04o}; the vault must not be "
                "reachable by group or other"
            )
        if path.exists():
            file_stat = path.stat()
            if file_stat.st_uid != identity.uid:
                raise VaultError(
                    f"{path} is owned by {file_stat.st_uid}, not by the vault identity "
                    f"{identity.uid}"
                )
            if file_stat.st_mode & 0o077:
                raise VaultError(
                    f"{path} has mode {file_stat.st_mode & 0o777:04o}; vault files must "
                    "not be reachable by group or other"
                )

    def write_secret_file(self, path: Path, payload: str) -> None:
        """Write a vault file with the private mode, refusing to follow links."""

        self.require_access(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=_PRIVATE_MODE)
        path.parent.chmod(_PRIVATE_MODE)
        temporary = path.with_name(f".{path.name}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        fd = os.open(temporary, flags, _PRIVATE_FILE_MODE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            temporary.replace(path)
            path.chmod(_PRIVATE_FILE_MODE)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise

    # -------------------------------------------------------------- migration

    def migrate(self, engagement_ids: list[str] | None = None) -> list[dict[str, str]]:
        """Move legacy secrets and audit state into the vault.

        The legacy files are copied first, verified byte for byte, and only
        then removed.  The audit chain keeps its content, so the migrated
        chain still verifies.
        """

        if not self.configured:
            raise VaultError(
                "the vault identity is not configured; set vault.uid and vault.gid "
                "in the configuration first"
            )
        self.require()
        moved: list[dict[str, str]] = []
        self.secrets_dir().mkdir(parents=True, exist_ok=True, mode=_PRIVATE_MODE)
        self.audit_dir().mkdir(parents=True, exist_ok=True, mode=_PRIVATE_MODE)

        for engagement_id in engagement_ids or []:
            legacy = self.legacy_secrets_file(engagement_id)
            if legacy.is_file():
                target = self.paths.secrets_file(engagement_id)
                self._copy_verified(legacy, target)
                legacy.unlink()
                moved.append(
                    {
                        "kind": "secrets",
                        "engagement": engagement_id,
                        "from": str(legacy),
                        "to": str(target),
                    }
                )

            legacy_log = self.legacy_audit_file(engagement_id)
            if legacy_log.is_file():
                target_log = self.paths.engagement_audit_file(engagement_id)
                self._copy_verified(legacy_log, target_log)
                legacy_log.unlink()
                moved.append(
                    {
                        "kind": "audit",
                        "engagement": engagement_id,
                        "from": str(legacy_log),
                        "to": str(target_log),
                    }
                )

        legacy_platform = self.legacy_audit_file(None)
        if legacy_platform.is_file():
            target_platform = self.paths.platform_audit_file()
            self._copy_verified(legacy_platform, target_platform)
            legacy_platform.unlink()
            moved.append(
                {
                    "kind": "audit",
                    "engagement": "platform",
                    "from": str(legacy_platform),
                    "to": str(target_platform),
                }
            )
        return moved

    def _copy_verified(self, source: Path, target: Path) -> None:
        if target.exists():
            raise VaultError(f"the vault already holds {target}; refusing to overwrite")
        source.chmod(_PRIVATE_FILE_MODE)
        shutil.copyfile(source, target)
        target.chmod(_PRIVATE_FILE_MODE)
        if source.read_bytes() != target.read_bytes():
            target.unlink(missing_ok=True)
            raise VaultError(f"the copy of {source} does not match the source file")
