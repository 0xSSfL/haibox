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
#
# ``user``/``login`` are here because ``curl -u admin:hunter2`` and
# ``netexec smb host -u admin -p hunter2`` carry a password in the *username*
# value; without them the credential survived into the command log, the audit
# log, and any transcript.  They are matched only as a whole flag (see
# ``SENSITIVE_FLAG_RE``), so ``--user-agent`` is not caught by accident.
_FLAG_NAMES = r"(?:password|passwd|pass|passphrase|token|api[-_]?key|secret|user|username|login)"
#: Short flags whose value is a credential.  ``-u``/``-U`` are curl's and
#: netexec's user (and curl's proxy-user) flags, and both accept ``user:pass``.
#: ``-p`` is deliberately absent: it means "port" in nmap, ssh, and nc, and
#: redacting it would hide the port from every legitimate command log entry.
#: The cost is that ``netexec ... -p hunter2`` still leaks; that is recorded in
#: ``docs/architecture.md`` rather than guessed at with an ambiguous rule.
_SHORT_FLAGS = r"(?:-u|-U)"
#: A long flag carrying one of the names, or one of the explicit short flags.
_FLAG_RE = rf"(?:--?{_FLAG_NAMES}|{_SHORT_FLAGS})"
INLINE_FLAG_RE = re.compile(rf"(?i)^({_FLAG_RE}=).*$")
_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

# A shell-quoted value (`--password 'my secret'`) is still one value.  A regex
# cannot delimit it reliably: shlex writes a value containing spaces as one
# quoted argument (`'--password=a b'`), an apostrophe inside a value as adjacent
# segments (`'it'"'"'s'`), and an escaped quote ends a naive `"[^"]*"`.  The
# scanner below therefore tokenises the line into shell words and decides on the
# *unquoted* form of each word.
_QUOTED_VALUE = r"(?:'[^']*'|\"[^\"]*\")"
_FLAG_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)([^\s]+)"),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/\-]+=*)"),
]
_WORD_SEPARATORS = " \t\r\n"


def _shell_words(text: str) -> list[tuple[int, int, str, bool]]:
    """Split ``text`` into ``(start, end, unquoted, quoted)`` shell words.

    Handles single quotes, double quotes with backslash escapes, unquoted
    backslash escapes, and adjacent segments (`'a'"b"`).  An unterminated quote
    runs to the end of the text, which is the safe direction: a truncated value
    is redacted rather than shown.
    """

    words: list[tuple[int, int, str, bool]] = []
    index = 0
    length = len(text)
    while index < length:
        while index < length and text[index] in _WORD_SEPARATORS:
            index += 1
        if index >= length:
            break
        start = index
        unquoted: list[str] = []
        quoted = False
        while index < length and text[index] not in _WORD_SEPARATORS:
            char = text[index]
            if char == "\\":
                quoted = True
                if index + 1 < length:
                    unquoted.append(text[index + 1])
                    index += 2
                else:
                    index += 1
                continue
            if char in "'\"":
                quote = char
                quoted = True
                index += 1
                while index < length and text[index] != quote:
                    if quote == '"' and text[index] == "\\" and index + 1 < length:
                        unquoted.append(text[index + 1])
                        index += 2
                        continue
                    unquoted.append(text[index])
                    index += 1
                index += 1
                continue
            unquoted.append(char)
            index += 1
        words.append((start, min(index, length), "".join(unquoted), quoted))
    return words


def _redact_flag_values(text: str) -> str:
    """Redact the value of every credential flag in a free-form command line."""

    words = _shell_words(text)
    redacted: list[tuple[int, int]] = []
    index = 0
    while index < len(words):
        start, end, value, _quoted = words[index]
        if INLINE_FLAG_RE.fullmatch(value):
            # `--password=secret` and the quoted form `'--password=a b'` alike:
            # the whole word is the credential, flag name included.
            redacted.append((start, end))
            index += 1
            continue
        if SENSITIVE_FLAG_RE.fullmatch(value) and index + 1 < len(words):
            next_start, next_end, next_value, next_quoted = words[index + 1]
            # A value on the next line belongs to something else: a flag at the
            # end of a transcript line has no value to hide.
            same_line = "\n" not in text[end:next_start]
            is_option = next_value.startswith("-") and not _NUMERIC_RE.fullmatch(
                next_value
            )
            # A quoted dash-prefixed word was written as a value on purpose
            # (`--password '-abc'`), so quoting overrides the option heuristic.
            if same_line and next_value and (next_quoted or not is_option):
                redacted.append((next_start, next_end))
                index += 2
                continue
        index += 1
    if not redacted:
        return text
    pieces: list[str] = []
    position = 0
    for start, end in redacted:
        pieces.append(text[position:start])
        pieces.append(REDACTED)
        position = end
    pieces.append(text[position:])
    return "".join(pieces)


_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/@\s]+)@")
SENSITIVE_FLAG_RE = re.compile(rf"(?i)^{_FLAG_RE}$")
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
