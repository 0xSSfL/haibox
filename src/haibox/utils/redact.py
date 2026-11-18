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

# A shell-quoted value (`--password 'my secret'`) is still one value.  A regex
# cannot delimit it reliably: shlex writes an apostrophe inside a value as
# adjacent segments (`'it'"'"'s'`), and an escaped quote ends a naive `"[^"]*"`.
# The scanner below consumes a whole shell word instead.
_QUOTED_VALUE = r"(?:'[^']*'|\"[^\"]*\")"
_FLAG_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)([^\s]+)"),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/\-]+=*)"),
]
_FLAG_IN_TEXT_RE = re.compile(rf"(?i)--?{_FLAG_NAMES}(?:=|\s+)")


def _consume_shell_word(text: str, start: int) -> int:
    """Return the end of the shell word beginning at ``start``.

    Handles single quotes, double quotes with backslash escapes, unquoted
    backslash escapes, and adjacent segments (`'a'"b"`), which is how a value
    containing a quote is written.
    """

    index = start
    length = len(text)
    while index < length:
        char = text[index]
        if char in " \t\r\n":
            break
        if char == "\\":
            index += 2
            continue
        if char in "'\"":
            quote = char
            index += 1
            while index < length and text[index] != quote:
                if quote == '"' and text[index] == "\\":
                    index += 1
                index += 1
            index += 1
            continue
        index += 1
    return min(index, length)


def _redact_flag_values(text: str) -> str:
    """Redact the value of every credential flag in a free-form command line."""

    pieces: list[str] = []
    position = 0
    while True:
        match = _FLAG_IN_TEXT_RE.search(text, position)
        if match is None:
            pieces.append(text[position:])
            return "".join(pieces)
        pieces.append(text[position : match.end()])
        value_start = match.end()
        value_end = _consume_shell_word(text, value_start)
        if value_end == value_start:
            position = value_start
            continue
        value = text[value_start:value_end]
        # A flag where the value should be means the value was omitted; keep the
        # flag so its own value is still redacted on a later pass.
        stripped = value.strip("'\"")
        if stripped.startswith("-") and not _NUMERIC_RE.fullmatch(stripped):
            position = value_start
            continue
        pieces.append(REDACTED)
        position = value_end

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
    text = _redact_flag_values(text)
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
