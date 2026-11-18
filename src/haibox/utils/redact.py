"""Redaction helpers.

The audit log and command previews must never contain secret material.  This
module intentionally errs on the side of over-redaction: it handles explicit
secret keys, common credential-looking flags, URL userinfo, and bearer tokens.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "***REDACTED***"

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "cookie",
    "session",
)

# One name list drives text patterns, argv flags, and inline values, so the same
# credential is redacted however it is spelled.
_FLAG_NAMES = r"(?:password|passwd|pass|passphrase|token|api[-_]?key|secret)"
INLINE_FLAG_RE = re.compile(rf"(?i)^(--?{_FLAG_NAMES}=).*$")
_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

# A shell-quoted value (`--password 'my secret'`) is still one value: the
# plain pattern stops at the first space and would leave the rest visible in a
# wrapped command line or a transcript.
_QUOTED_VALUE = r"(?:'[^']*'|\"[^\"]*\")"
_FLAG_PATTERNS = [
    re.compile(rf"(?i)(--?{_FLAG_NAMES}(?:=|\s+))({_QUOTED_VALUE})"),
    re.compile(rf"(?i)(--?{_FLAG_NAMES}(?:=|\s+))([^\s]+)"),
    re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)([^\s]+)"),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/\-]+=*)"),
]

_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/@\s]+)@")
SENSITIVE_FLAG_RE = re.compile(rf"(?i)^--?{_FLAG_NAMES}$")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b("
    r"[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL)"
    r"[A-Z0-9_]*=)" + "(" + _QUOTED_VALUE + r"|[^\s]+)"
)


# Keys that describe an authorisation rather than carry a credential.  They are
# evidence, so redacting them would destroy the value the audit log exists for.
_NON_SECRET_KEYS = frozenset(
    {
        "authorization_ref",
        "authorization_reference",
        "authorized_by",
        "scope_hash",
        "profile_hash",
        "command_hash",
    }
)


def is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in _NON_SECRET_KEYS:
        return False
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_text(value: str) -> str:
    """Redact common credential shapes from a free-form string."""

    text = _URL_USERINFO.sub(lambda m: f"{m.group(1)}{REDACTED}@", value)
    # Flags first: the env-style assignment pattern would otherwise consume the
    # opening quote of `--password="a b"` and leave the rest of the value.
    for pattern in _FLAG_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    return _SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}{REDACTED}", text)


def redact(value: Any) -> Any:
    """Recursively redact a JSON-like value."""

    if isinstance(value, Mapping):
        return {
            str(key): (REDACTED if is_sensitive_key(str(key)) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_args(args: Iterable[str]) -> list[str]:
    """Redact a command argument vector without changing its shape.

    An argument vector separates a flag from its value, so ``--password``
    followed by ``hunter2`` has to be handled positionally: per-string
    redaction alone would keep the value.  ``--password=hunter2`` is handled by
    the flag pattern in :func:`redact_text`.
    """

    redacted: list[str] = []
    hide_next = False
    for arg in args:
        stripped = arg.strip()
        if hide_next:
            # A flag where the value should be means the value was omitted; keep
            # the flag and evaluate it below, so its own value is not exposed.
            if not (stripped.startswith("-") and not _NUMERIC_RE.fullmatch(stripped)):
                redacted.append(REDACTED)
                hide_next = False
                continue
            hide_next = False
        inline = INLINE_FLAG_RE.match(stripped)
        if inline is not None:
            # Redact the whole inline value, including any spaces in it.
            redacted.append(f"{inline.group(1)}{REDACTED}")
            continue
        redacted.append(redact_text(arg))
        if SENSITIVE_FLAG_RE.fullmatch(stripped):
            hide_next = True
    return redacted


def redact_env(env: Mapping[str, str]) -> dict[str, str]:
    return {
        key: (REDACTED if is_sensitive_key(key) else value)
        for key, value in env.items()
    }
