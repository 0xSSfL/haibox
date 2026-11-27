"""Opt-in session transcript capture.

A transcript is the only record of what an interactive tool printed, which is
often where the useful evidence is.  It is also the easiest way to leak a
secret into a mounted directory, so capture is opt-in and the stored bytes are
redacted.

The transcript is written inside the runner to ``/workspace/logs`` (the only
writable path) and is therefore **runner-controlled data** — both the file and
the directory that holds it. The host therefore opens the directory itself with
``O_NOFOLLOW|O_DIRECTORY`` and does everything else relative to that descriptor:
the file read, the stale-file sweep, and the unlink. It never follows a link out
of that directory, never rewrites an inode in place, and never reopens the path
after reading it:

1. read the file through a no-follow descriptor and require a regular file;
2. redact the bytes in memory;
3. store those exact bytes in the evidence store (``add_bytes``);
4. unlink the workspace copy.

The raw transcript therefore exists only for the duration of the session, and
the only surviving copy is the redacted evidence record referenced by the
command that produced it.
"""

from __future__ import annotations

import contextlib
import errno
import os
import re
import shlex
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex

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
    cleanup_error: str | None = None


def transcript_name(prefix: str = "session") -> str:
    """Name a recording uniquely enough that two sessions cannot collide."""

    stamp = iso_now().replace("-", "").replace(":", "").replace(".", "")
    return f"{prefix}-{stamp[:15]}Z-{token_hex(2)}.log"


def reserve_name(dir_fd: int, prefix: str = "session") -> str:
    """Claim a transcript name in the workspace before the recorder writes it.

    The name is predictable enough that a runner could plant a symlink where the
    transcript will appear.  Creating the file with ``O_EXCL`` makes that plant a
    collision the host notices, and the retry picks a name the runner has not
    seen.  ``script`` truncates the empty file when it starts.
    """

    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(5):
        name = transcript_name(prefix)
        try:
            fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            continue
        os.close(fd)
        return name
    raise EvidenceError("could not reserve a transcript name in the workspace")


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


def _unlink_entry(path: Path) -> bool:
    """Remove a directory entry without touching whatever it points at."""

    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    return True


def open_log_dir(workspace: Path) -> int:
    """Open (creating it if needed) the workspace log directory, no-follow.

    ``workspace/logs`` is runner-writable, so it can be replaced by a symlink
    between two commands. Opening it by path and then calling ``chmod`` or
    ``iterdir`` would act on the link target. The entry is removed and recreated
    instead, and the returned descriptor is the only handle used afterwards.

    The caller owns the descriptor and must close it.
    """

    workspace.mkdir(parents=True, exist_ok=True)
    path = workspace / "logs"
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    for _ in range(3):
        try:
            # os.mkdir is deliberate: the following open() is no-follow, and a
            # path helper would hide the fact that this entry is untrusted.
            os.mkdir(path, 0o700)  # noqa: PTH102
        except FileExistsError:
            pass
        except OSError as exc:
            raise EvidenceError(f"cannot create the log directory: {exc}") from exc
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            # A link or plain file planted by the runner: drop the entry (never
            # its target) and try to create a real directory.
            if exc.errno in (errno.ELOOP, errno.ENOTDIR) and _unlink_entry(path):
                continue
            raise EvidenceError(f"cannot open the log directory: {exc}") from exc
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o700)
        return fd
    raise EvidenceError("cannot open the log directory: it is not a directory")


def read_untrusted(
    source: str | os.PathLike[str],
    *,
    dir_fd: int | None = None,
    max_bytes: int = MAX_TRANSCRIPT_BYTES,
) -> bytes:
    """Read a runner-writable file without following links or blocking."""

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(source, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise EvidenceError(f"cannot open transcript {source}: {exc}") from exc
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


# Both the reserved shape and the pre-reservation shape have to be swept: an
# interrupted session can leave a transcript written by the older version.
_TRANSCRIPT_NAME_RE = re.compile(
    r"^(?:run|shell|session)-\d{8}T\d{6,7}Z(?:-[0-9a-f]{4})?\.log$"
)


def purge_stale(dir_fd: int, *, older_than_hours: int = 24, now: float | None = None) -> int:
    """Delete transcripts left behind by an interrupted session.

    A raw transcript normally disappears as soon as the command ends.  If the
    host process is killed mid-session the file survives in the workspace, so
    the next capture removes leftovers older than the cutoff.  Only names this
    module generates are considered, only regular files are unlinked, and every
    lookup is relative to the already-open directory.
    """

    cutoff = (now if now is not None else time.time()) - older_than_hours * 3600
    removed = 0
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return 0
    for name in names:
        # Only names this module generates, so a runner's own file is never a
        # deletion candidate.
        if not _TRANSCRIPT_NAME_RE.fullmatch(name):
            continue
        try:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_mtime > cutoff:
            continue
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            continue
        removed += 1
    return removed


def capture(
    store: EvidenceStore,
    name: str,
    *,
    dir_fd: int,
    command_id: str = "",
) -> TranscriptResult:
    """Read, redact, store, and remove a captured transcript.

    ``name`` is resolved relative to ``dir_fd``, the already-verified log
    directory, so the runner cannot redirect the host to another directory
    between the check and the read.
    """

    # The caller passes a bare name; a path would escape the descriptor.
    name = name.rsplit("/", 1)[-1]
    data: bytes | None = None
    error: str | None = None
    evidence: EvidenceEntry | None = None
    redactions = 0
    removed = False
    cleanup_error: str | None = None
    # The raw transcript must not survive this function on any path, so the
    # unlink lives in `finally`: an unexpected exception in redaction or storage
    # is exactly when the file would otherwise be left behind.
    try:
        data = read_untrusted(name, dir_fd=dir_fd)
        if not data:
            # A reserved name the recorder never wrote means `script` did not
            # start. There is nothing to keep, but the operator should hear it.
            error = "the recorder wrote nothing to the transcript"
        else:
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
    finally:
        try:
            os.unlink(name, dir_fd=dir_fd)
            removed = True
        except FileNotFoundError:
            removed = True
        except OSError as exc:
            removed = False
            cleanup_error = str(exc)
    if error is None and evidence is None and data:
        error = "transcript was not stored"
    return TranscriptResult(
        source_name=name,
        evidence=evidence,
        redactions=redactions,
        error=error,
        removed=removed,
        cleanup_error=cleanup_error,
    )
