"""Opt-in session transcript capture.

A transcript is the only record of what an interactive tool printed, which is
often where the useful evidence is.  It is also the easiest way to leak a
secret into a mounted directory, so capture is opt-in and the stored bytes are
redacted.

The transcript is written inside the runner to ``/workspace/logs`` (that is the
only writable path), then the host copies it into the evidence store with a
redaction pass and overwrites the workspace copy with the redacted text.  The
raw transcript therefore exists only for the duration of the session, and the
copy that survives is the redacted one, referenced by the command that produced
it.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from pathlib import Path

from haibox.errors import EvidenceError
from haibox.evidence import EvidenceEntry, EvidenceStore
from haibox.utils.redact import REDACTED, redact_text
from haibox.utils.time import iso_now

CONTAINER_LOG_DIR = "/workspace/logs"


@dataclass(frozen=True)
class TranscriptResult:
    host_path: Path
    evidence: EvidenceEntry | None
    redactions: int
    error: str | None = None


def transcript_name(prefix: str = "session") -> str:
    stamp = iso_now().replace("-", "").replace(":", "").replace(".", "")
    return f"{prefix}-{stamp[:15]}Z.log"


def container_path(name: str) -> str:
    return f"{CONTAINER_LOG_DIR}/{name}"


def wrap_argv(argv: list[str], path: str) -> list[str]:
    """Wrap a one-off command so ``script`` records it to ``path``.

    ``-q`` keeps the recording silent, ``-e`` returns the command's exit code
    (without it ``script`` always reports success), and ``-c`` passes the
    command as one shell string, so it is quoted with ``shlex``.
    """

    return ["script", "-q", "-e", "-c", shlex.join(argv), path]


def wrap_interactive(path: str, shell: str = "/bin/bash") -> list[str]:
    """Wrap an interactive shell the same way."""

    return ["script", "-q", "-e", path, shell]


def redact_file(path: Path) -> tuple[int, int]:
    """Redact a transcript in place; return ``(bytes, redactions)``.

    Returns the number of redaction markers introduced, so the audit entry can
    say whether the transcript needed scrubbing.  A file that cannot be read is
    left untouched and reported by the caller.
    """

    text = path.read_text(encoding="utf-8", errors="replace")
    redacted = redact_text(text)
    if redacted == text:
        return len(redacted.encode("utf-8")), 0
    redactions = redacted.count(REDACTED) - text.count(REDACTED)
    path.write_text(redacted, encoding="utf-8")
    path.chmod(0o600)
    return len(redacted.encode("utf-8")), max(redactions, 1)


def capture(
    store: EvidenceStore,
    source: Path,
    *,
    command_id: str = "",
) -> TranscriptResult:
    """Redact a captured transcript, store it as evidence, and link the command."""

    if not source.is_file():
        return TranscriptResult(
            host_path=source,
            evidence=None,
            redactions=0,
            error=f"transcript was not written: {source}",
        )
    try:
        _, redactions = redact_file(source)
        entry = store.add(
            source,
            note="session transcript (redacted)",
            tags=["transcript"],
            command_id=command_id,
        )
    except (OSError, EvidenceError) as exc:
        return TranscriptResult(
            host_path=source, evidence=None, redactions=0, error=str(exc)
        )
    return TranscriptResult(
        host_path=source, evidence=entry, redactions=redactions, error=None
    )
