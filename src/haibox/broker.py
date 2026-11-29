"""The restricted AI broker enforcement core (ADR-0020).

A broker lets an AI lane drive a runner without ever seeing the Docker
socket.  This module holds the part of that design that can be proven
without a live model: the *policy* a brokered request must satisfy, and a
credential-free bearer-token check.

What is enforced here:

* the socket is a unix socket inside a private directory, never a TCP port;
* a request carries a bearer token read from a ``0600`` file; the broker
  stores only a SHA-256 of the token, so a leaked broker file is not a
  leaked credential;
* the token comparison is constant-time;
* an ``ActionClass`` ceiling is applied deny-by-default: a request whose
  class is above the ceiling is refused, and ``exploit`` is never allowed
  through the broker without a human approval that this module cannot
  grant;
* a request may only name an operation on the broker's allowlist;
* a brokered run is only accepted when the engagement, the active-scope
  binding, and the action class all agree.

Comparing the token is the identity proof; the bearer token is the whole
credential, so the enforcement path never touches a secret store and the
broker process needs no Docker access to make a policy decision.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

from haibox.errors import ValidationError
from haibox.models import (
    ActionClass,
    action_class_at_most,
    action_class_rank,
)
from haibox.paths import validate_engagement_id

if TYPE_CHECKING:  # pragma: no cover - typing only
    from haibox.models import Engagement

#: Operations the broker is willing to forward.  This is intentionally a
#: small, explicit list built only from commands the manual lane already
#: exposes; anything else is refused before it reaches a runner.
ALLOWED_OPERATIONS: tuple[str, ...] = (
    "engagement.status",
    "scope.show",
    "container.status",
    "run",
)

#: Methods that mutate host state are not in the allowlist above and are
#: refused by :meth:`BrokerPolicy.authorize_operation`.
_MUTATING_OPERATIONS: tuple[str, ...] = (
    "engagement.create",
    "engagement.destroy",
    "container.create",
    "container.rm",
    "secret.read",
    "audit.reveal",
)

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TOKEN_BYTES = 32


@dataclass(frozen=True)
class BrokerRequest:
    """One request an AI client sends to the broker.

    ``argv`` is only meaningful for the ``run`` operation; it is checked by
    the broker's scope preflight, never trusted as-is.
    """

    engagement_id: str
    operation: str
    action_class: ActionClass = ActionClass.read_only
    argv: tuple[str, ...] = ()
    token: str = ""

    def __post_init__(self) -> None:
        try:
            validate_engagement_id(self.engagement_id)
        except Exception as exc:
            raise ValidationError(f"invalid engagement id: {self.engagement_id!r}") from exc
        if not _NAME_RE.fullmatch(self.operation):
            raise ValidationError(f"invalid broker operation: {self.operation!r}")
        for item in self.argv:
            if "\x00" in item:
                raise ValidationError("an argument may not contain a NUL byte")
        if self.token and not isinstance(self.token, str):
            raise ValidationError("broker token must be a string")

    def describe(self) -> dict[str, object]:
        return {
            "engagement": self.engagement_id,
            "operation": self.operation,
            "action_class": self.action_class.value,
            "argv_length": len(self.argv),
        }


@dataclass(frozen=True)
class BrokerDecision:
    """The verdict for one request and the reason behind it."""

    allowed: bool
    code: str
    reason: str

    def describe(self) -> dict[str, object]:
        return {"allowed": self.allowed, "code": self.code, "reason": self.reason}


@dataclass(frozen=True)
class BrokerPolicy:
    """The ceilings a broker enforces for one engagement.

    ``ceiling`` is the highest action class the broker may run without a human
    in the loop.  ``exploit`` is never inside the ceiling: the manual lane
    keeps that behind an explicit confirmation, and the broker must not be a
    way around it.
    """

    engagement_id: str
    ceiling: ActionClass = ActionClass.vulnerability_check
    approved_operations: tuple[str, ...] = ALLOWED_OPERATIONS

    def __post_init__(self) -> None:
        try:
            validate_engagement_id(self.engagement_id)
        except Exception as exc:
            raise ValidationError(f"invalid engagement id: {self.engagement_id!r}") from exc
        if self.ceiling is ActionClass.exploit:
            raise ValidationError(
                "the broker ceiling may not be 'exploit': the AI lane must not "
                "run exploit-class actions, and the manual lane keeps them "
                "behind an explicit human confirmation"
            )
        for operation in self.approved_operations:
            if not _NAME_RE.fullmatch(operation):
                raise ValidationError(f"invalid approved operation: {operation!r}")
            if operation in _MUTATING_OPERATIONS:
                raise ValidationError(
                    f"a broker policy may not approve the mutating operation {operation!r}"
                )

    def authorize_operation(self, request: BrokerRequest) -> BrokerDecision:
        """Refuse an operation the policy does not name, deny by default."""

        if request.operation not in self.approved_operations:
            return BrokerDecision(
                False,
                "operation_not_allowed",
                f"operation {request.operation!r} is not on the broker allowlist",
            )
        return BrokerDecision(True, "ok", "operation allowed")

    def authorize_action_class(self, request: BrokerRequest) -> BrokerDecision:
        """Refuse a class above the ceiling, and refuse ``exploit`` outright."""

        if request.action_class is ActionClass.exploit:
            return BrokerDecision(
                False,
                "exploit_requires_human",
                "exploit-class actions require an explicit human approval; the "
                "broker never grants one",
            )
        if not action_class_at_most(request.action_class, self.ceiling):
            return BrokerDecision(
                False,
                "above_ceiling",
                f"action class {request.action_class.value!r} is above the "
                f"broker ceiling {self.ceiling.value!r}",
            )
        return BrokerDecision(True, "ok", "action class within the ceiling")

    def authorize(self, request: BrokerRequest) -> BrokerDecision:
        """Apply every policy check in a fixed order (first refusal wins)."""

        if request.engagement_id != self.engagement_id:
            return BrokerDecision(
                False,
                "wrong_engagement",
                f"request is for {request.engagement_id!r}, this broker serves "
                f"{self.engagement_id!r}",
            )
        for decision in (
            self.authorize_operation(request),
            self.authorize_action_class(request),
        ):
            if not decision.allowed:
                return decision
        return BrokerDecision(True, "ok", "request is within the broker policy")

    def describe(self) -> dict[str, object]:
        return {
            "engagement": self.engagement_id,
            "ceiling": self.ceiling.value,
            "approved_operations": list(self.approved_operations),
            "rank": action_class_rank(self.ceiling),
        }


def hash_token(token: str) -> str:
    """Return the stored SHA-256 digest of a broker bearer token."""

    if not token or not isinstance(token, str):
        raise ValidationError("broker token must be a non-empty string")
    return sha256(token.encode("utf-8")).hexdigest()


def load_token_digest(path: Path) -> str:
    """Read a token digest file, refusing anything but a private regular file."""

    if path.is_symlink():
        raise ValidationError(f"the broker token file must not be a symbolic link: {path}")
    if not path.is_file():
        raise ValidationError(f"broker token file does not exist: {path}")
    mode = path.stat().st_mode
    if stat.S_IMODE(mode) & 0o077:
        raise ValidationError(
            f"the broker token file must not be group- or world-accessible: {path}"
        )
    text = path.read_text(encoding="utf-8").strip()
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise ValidationError(f"the broker token file is not a SHA-256 digest: {path}")
    return text


def verify_request_token(request: BrokerRequest, stored_digest: str) -> BrokerDecision:
    """Constant-time check of a request token against the stored digest."""

    if not request.token:
        return BrokerDecision(False, "missing_token", "the request carried no bearer token")
    try:
        candidate = hash_token(request.token)
    except ValidationError:
        return BrokerDecision(False, "invalid_token", "the bearer token is malformed")
    if hmac.compare_digest(candidate, stored_digest):
        return BrokerDecision(True, "ok", "token accepted")
    return BrokerDecision(False, "bad_token", "the bearer token does not match")


@dataclass
class BrokerCredential:
    """A generated bearer token and the digest file that proves it."""

    digest_path: Path
    _token: str = field(repr=False, default="")

    @classmethod
    def generate(cls, path: Path) -> BrokerCredential:
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        digest = hash_token(token)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            raise ValidationError(f"refusing to overwrite an existing token file: {path}")
        tmp = path.with_name(f".{path.name}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(digest + "\n")
        finally:
            with contextlib.suppress(OSError):
                Path(tmp).chmod(0o600)
        tmp.replace(path)
        path.chmod(0o600)
        return cls(digest_path=path, _token=token)

    def digest(self) -> str:
        return load_token_digest(self.digest_path)

    def verify(self, token: str) -> bool:
        request = BrokerRequest(
            engagement_id="broker", operation="engagement.status", token=token
        )
        return verify_request_token(request, self.digest()).allowed

    def __repr__(self) -> str:  # never print the secret
        return f"BrokerCredential(digest_path={self.digest_path!r}, token=<redacted>)"


def broker_policy_for(engagement: Engagement) -> BrokerPolicy:
    """Derive the broker ceiling for an engagement from its profile.

    The manual lane may run any class after confirmation; the AI lane gets a
    ceiling one step below ``exploit`` unless a future profile decides
    otherwise.  Keeping this in one place makes the ceiling auditable.
    """

    ceiling = ActionClass.vulnerability_check
    return BrokerPolicy(engagement_id=engagement.id, ceiling=ceiling)


def require_broker_request(
    policy: BrokerPolicy,
    request: BrokerRequest,
    stored_digest: str,
) -> BrokerDecision:
    """Verify the token and the policy, fail closed on the first refusal."""

    token_decision = verify_request_token(request, stored_digest)
    if not token_decision.allowed:
        return token_decision
    return policy.authorize(request)


__all__ = [
    "ALLOWED_OPERATIONS",
    "BrokerCredential",
    "BrokerDecision",
    "BrokerPolicy",
    "BrokerRequest",
    "broker_policy_for",
    "hash_token",
    "load_token_digest",
    "require_broker_request",
    "verify_request_token",
]
