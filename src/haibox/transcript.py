"""Opt-in session transcript capture.

A transcript is the only record of what an interactive tool printed, which is
often where the useful evidence is.  It is also the easiest way to leak a
secret into a mounted directory, so capture is opt-in and the stored bytes are
redacted.

The transcript is written inside the runner to ``/workspace/logs`` (the only
writable path) and is therefore **runner-controlled data**.  The host never
follows a link out of that directory, never rewrites the inode in place, and
never reopens the path after reading it:

1. read the file through a no-follow descriptor and require a regular file;
2. redact the bytes in memory;
3. store those exact bytes in the evidence store (``add_bytes``);
4. unlink the workspace copy.

The raw transcript therefore exists only for the duration of the session, and
the only surviving copy is the redacted evidence record referenced by the
command that produced it.
"""

from __future__ import annotations

import os
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path

from haibox.errors import EvidenceError
from haibox.evidence import EvidenceEntry, EvidenceStore
from haibox.utils.redact import REDACTED, redact_text
from haibox.utils.time import iso_now

CONTAINER_LOG_DIR = "/workspace/logs"
MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class TranscriptResult:
    source_name: str
    evidence: EvidenceEntry | None
    redactions: int
    error: str | None = None
    removed: bool = False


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
    """Wrap an interactive shell the same way.

    ``script`` takes the command through ``-c``; a positional argument after
    the file is not accepted by util-linux.
    """

    return ["script", "-q", "-e", "-c", shell, path]


def read_untrusted(path: Path, *, max_bytes: int = MAX_TRANSCRIPT_BYTES) -> bytes:
    """Read a runner-writable file without following links or blocking."""

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise EvidenceError(f"cannot open transcript {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise EvidenceError("transcript is not a regular file")
        if info.st_size > max_bytes:
            raise EvidenceError(
                f"transcript is larger than {max_bytes} bytes; not captured"
            )
        chunks: list[bytes] = []
        remaining = max_bytes
        while True:
            chunk = os.read(fd, min(1024 * 1024, remaining + 1))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if remaining < 0:
                raise EvidenceError(
                    f"transcript grew past {max_bytes} bytes while being read; not captured"
                )
        return b"".join(chunks)
    finally:
        os.close(fd)


def redact_bytes(data: bytes) -> tuple[bytes, int]:
    """Redact a transcript in memory; return the bytes and the change count."""

    text = data.decode("utf-8", errors="replace")
    redacted = redact_text(text)
    if redacted == text:
        return redacted.encode("utf-8"), 0
    redactions = redacted.count(REDACTED) - text.count(REDACTED)
    return redacted.encode("utf-8"), max(redactions, 1)


def _remove(path: Path) -> bool:
    """Remove the workspace copy, including a link the runner planted.

    ``unlink`` removes the directory entry, never the target of a symbolic
    link, so this cannot delete a host file through a planted link.
    """

    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    return True


def capture(
    store: EvidenceStore,
    source: Path,
    *,
    command_id: str = "",
) -> TranscriptResult:
    """Read, redact, store, and remove a captured transcript."""

    name = source.name
    data: bytes | None = None
    error: str | None = None
    try:
        data = read_untrusted(source)
    except (OSError, EvidenceError) as exc:
        error = str(exc)
    evidence: EvidenceEntry | None = None
    redactions = 0
    if data is not None:
        try:
            redacted, redactions = redact_bytes(data)
            evidence = store.add_bytes(
                redacted,
                original_name=name,
                note="session transcript (redacted)",
                tags=["transcript"],
                command_id=command_id,
            )
        except (OSError, EvidenceError) as exc:
            error = str(exc)
    removed = _remove(source)
    if error is None and evidence is None:
        error = "transcript was not stored"
    return TranscriptResult(
        source_name=name,
        evidence=evidence,
        redactions=redactions,
        error=error,
        removed=removed,
    )
