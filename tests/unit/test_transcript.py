"""Opt-in transcript capture, redaction, and evidence linking (B1)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.evidence import EvidenceStore
from haibox.paths import Paths
from haibox.runtime.base import ExecResult
from haibox.transcript import (
    capture,
    container_path,
    open_log_dir,
    purge_stale,
    read_untrusted,
    redact_bytes,
    reserve_name,
    transcript_name,
    wrap_argv,
    wrap_interactive,
)
from haibox.utils.redact import REDACTED
from tests.conftest import TEST_GID, TEST_UID, invoke
from tests.fakes import FakeRuntime

FIXED_NAME = "session-test.log"


@pytest.fixture
def fixed_transcript_name(monkeypatch: pytest.MonkeyPatch) -> str:
    # The name is claimed through `reserve_name`, which draws it here.
    monkeypatch.setattr(
        "haibox.transcript.transcript_name",
        lambda prefix="session": FIXED_NAME,
    )
    return FIXED_NAME


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend the runner has ``script``; the probe itself is tested separately."""

    monkeypatch.setattr(
        "haibox.cli.execution_cmd._recorder_available", lambda runtime, name: True
    )


class RecordingRuntime(FakeRuntime):
    """Fake runtime whose ``script`` invocation writes a transcript, like the real one.

    The file is created *during* the call, so a test that only pre-creates it
    would not prove that the CLI prepared the directory or that capture reads
    what the recorder produced.
    """

    def __init__(self, log_dir: Path, payload: bytes) -> None:
        super().__init__()
        self.log_dir = log_dir
        self.payload = payload
        self.transcript_calls: list[tuple[str, ...]] = []

    def exec_capture(
        self, name: str, command: list[str], timeout: int | None = None
    ) -> ExecResult:
        if command[:1] == ["script"]:
            self.transcript_calls.append(tuple(command))
            target = self.log_dir / Path(command[-1]).name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.payload)
            target.chmod(0o600)
        return super().exec_capture(name, command, timeout)


def test_wrap_argv_quotes_the_command() -> None:
    wrapped = wrap_argv(["nmap", "-sV", "10.10.20.5"], container_path("x.log"))

    assert wrapped[:4] == ["script", "-q", "-e", "-c"]
    assert wrapped[4] == "nmap -sV 10.10.20.5"
    assert wrapped[5] == "/workspace/logs/x.log"


def test_wrap_argv_quotes_embedded_spaces() -> None:
    wrapped = wrap_argv(["sh", "-c", "echo hello world"], container_path("x.log"))
    assert wrapped[4] == "sh -c 'echo hello world'"


def test_wrap_interactive_passes_the_shell_with_dash_c() -> None:
    # util-linux `script` rejects a positional command after the file, so the
    # shell must go through -c.
    assert wrap_interactive(container_path("x.log")) == [
        "script",
        "-q",
        "-e",
        "-c",
        "/bin/bash",
        "/workspace/logs/x.log",
    ]


def test_redact_bytes_scrubs_and_counts() -> None:
    data = b"nmap --password hunter2 10.10.20.5\ntoken=abc123\n"

    redacted, redactions = redact_bytes(data)

    text = redacted.decode()
    assert "hunter2" not in text
    assert "abc123" not in text
    assert REDACTED in text
    assert redactions >= 1
    # Idempotent: existing markers are not counted again.
    assert redact_bytes(redacted)[1] == 0


def test_read_untrusted_refuses_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "host-file"
    target.write_text("host data", encoding="utf-8")
    link = tmp_path / "session.log"
    link.symlink_to(target)

    with pytest.raises(Exception, match="cannot open transcript"):
        read_untrusted(link)
    assert target.read_text(encoding="utf-8") == "host data"


def test_read_untrusted_refuses_a_symlink_inside_the_log_directory(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    vhost = tmp_path / "host-file"
    vhost.write_text("host data", encoding="utf-8")
    (log_dir / "session.log").symlink_to(vhost)
    fd = open_log_dir(tmp_path)

    try:
        with pytest.raises(Exception, match="cannot open transcript"):
            read_untrusted("session.log", dir_fd=fd)
    finally:
        os.close(fd)
    assert vhost.read_text(encoding="utf-8") == "host data"


def test_read_untrusted_refuses_a_directory(tmp_path: Path) -> None:
    directory = tmp_path / "session.log"
    directory.mkdir()

    with pytest.raises(Exception, match="not a regular file"):
        read_untrusted(directory)


def test_read_untrusted_refuses_an_oversized_file(tmp_path: Path) -> None:
    path = tmp_path / "session.log"
    path.write_bytes(b"x" * 64)

    with pytest.raises(Exception, match="larger than"):
        read_untrusted(path, max_bytes=16)


def test_open_log_dir_replaces_a_planted_link_without_touching_its_target(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    host_dir = tmp_path / "host-dir"
    host_dir.mkdir(mode=0o755)
    (host_dir / "keep.me").write_text("host data", encoding="utf-8")
    (workspace / "logs").symlink_to(host_dir)

    fd = open_log_dir(workspace)

    try:
        assert stat.S_ISDIR(os.fstat(fd).st_mode)
        assert os.fstat(fd).st_mode & 0o777 == 0o700
        # Listing through the descriptor proves the descriptor names the new
        # empty directory, not the host directory it pointed at before.
        assert os.listdir(fd) == []  # noqa: PTH208
    finally:
        os.close(fd)
    assert not (workspace / "logs").is_symlink()
    # The link target keeps its contents and its permissions.
    assert (host_dir / "keep.me").read_text(encoding="utf-8") == "host data"
    assert host_dir.stat().st_mode & 0o777 == 0o755


def test_capture_redacts_stores_and_removes_the_workspace_copy(tmp_path: Path) -> None:
    log_dir = tmp_path / "workspace" / "logs"
    log_dir.mkdir(parents=True)
    (log_dir / "session.log").write_text("curl --token s3cr3t\n", encoding="utf-8")
    store = EvidenceStore(tmp_path / "evidence")
    fd = open_log_dir(tmp_path / "workspace")

    try:
        result = capture(store, "session.log", dir_fd=fd, command_id="cmd-000002-deadbeef")
    finally:
        os.close(fd)

    assert result.error is None
    assert result.evidence is not None
    assert result.evidence.command_id == "cmd-000002-deadbeef"
    assert result.evidence.tags == ["transcript"]
    assert result.redactions >= 1
    assert result.removed is True
    assert not (log_dir / "session.log").exists()
    assert store.verify().valid
    stored = store.path_for(result.evidence).read_text(encoding="utf-8")
    assert "s3cr3t" not in stored
    assert REDACTED in stored


def test_capture_refuses_a_symlink_and_removes_it(tmp_path: Path) -> None:
    log_dir = tmp_path / "workspace" / "logs"
    log_dir.mkdir(parents=True)
    vhost = tmp_path / "host-file"
    vhost.write_text("host data", encoding="utf-8")
    link = log_dir / "session.log"
    link.symlink_to(vhost)
    fd = open_log_dir(tmp_path / "workspace")

    try:
        result = capture(EvidenceStore(tmp_path / "evidence"), "session.log", dir_fd=fd)
    finally:
        os.close(fd)

    assert result.evidence is None
    assert result.error is not None
    # The link is gone; the file it pointed at is untouched.
    assert not link.exists() and not link.is_symlink()
    assert vhost.read_text(encoding="utf-8") == "host data"
    assert EvidenceStore(tmp_path / "evidence").list() == []


def test_purge_stale_removes_only_old_transcripts(tmp_path: Path) -> None:
    now = 1_800_000_000.0
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    old = log_dir / "run-20261117T010101Z-abcd.log"
    recent = log_dir / "run-20261117T020202Z-abcd.log"
    foreign = log_dir / "nuclei-output.log"
    # Recognisable prefix but not a generated name: must survive.
    lookalike = log_dir / "run-notes.log"
    for path, age in (
        (old, 3 * 24 * 3600),
        (recent, 60),
        (foreign, 3 * 24 * 3600),
        (lookalike, 3 * 24 * 3600),
    ):
        path.write_text("x", encoding="utf-8")
        os.utime(path, (now - age, now - age))

    fd = open_log_dir(tmp_path)
    try:
        removed = purge_stale(fd, older_than_hours=24, now=now)
    finally:
        os.close(fd)

    assert removed == 1
    assert not old.exists()
    assert recent.exists()
    # A file we did not generate is never removed.
    assert foreign.exists()
    assert lookalike.exists()


def test_transcript_names_are_recognisable_and_unique() -> None:
    first = transcript_name("run")
    second = transcript_name("run")

    assert first.startswith("run-")
    assert first.endswith(".log")
    # Two sessions in the same second must not share a recording.
    assert first != second


def test_capture_reports_a_missing_transcript(tmp_path: Path) -> None:
    fd = open_log_dir(tmp_path)

    try:
        result = capture(EvidenceStore(tmp_path / "evidence"), "missing.log", dir_fd=fd)
    finally:
        os.close(fd)

    assert result.evidence is None
    assert "cannot open transcript" in (result.error or "")


def _events(paths: Paths) -> list[str]:
    return [
        entry["event"]
        for entry in AuditLog(paths.engagement_audit_file("demo")).read()
    ]


def test_run_with_transcript_records_evidence_and_cleans_up(
    cli_runner: CliRunner,
    paths: Paths,
    cli: FakeRuntime,
    fixed_transcript_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engagement = _engagement(paths)
    runtime = RecordingRuntime(
        paths.workspace_dir(engagement.id) / "logs",
        b"nmap --password hunter2 10.10.20.5:443\n",
    )

    def factory(settings, on_command=None, *, network_profile=None, runner=None):
        del settings, runner, on_command, network_profile
        return runtime

    monkeypatch.setattr("haibox.cli.context.DockerCli", factory)
    # The probe is exercised separately; this run is about capture.
    monkeypatch.setattr(
        "haibox.cli.execution_cmd._recorder_available", lambda runtime, name: True
    )

    result = invoke(
        cli_runner, paths, "run", "--transcript", "--", "nmap", "10.10.20.5:443"
    )

    assert result.exit_code == 0, result.output
    assert runtime.transcript_calls
    assert "transcript.captured" in _events(paths)
    store = EvidenceStore(paths.evidence_dir(engagement.id))
    entries = [entry for entry in store.list() if "transcript" in entry.tags]
    assert len(entries) == 1
    command = CommandLog(paths.commands_file(engagement.id)).read()[-1]
    assert entries[0].command_id == command["id"]
    stored = store.path_for(entries[0]).read_text(encoding="utf-8")
    assert "hunter2" not in stored
    # The runner-written file does not survive; only the redacted evidence does.
    assert not (paths.workspace_dir(engagement.id) / "logs" / fixed_transcript_name).exists()
    verify = invoke(cli_runner, paths, "audit", "verify", "--engagement", "demo")
    assert verify.exit_code == 0, verify.output


def test_run_without_transcript_records_no_evidence(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "run", "--", "nmap", "10.10.20.5:443")

    assert result.exit_code == 0, result.output
    assert EvidenceStore(paths.evidence_dir("demo")).list() == []
    wrapped = cli.called("exec_capture")[0][1]
    assert "script" not in wrapped


def test_a_missing_recorder_degrades_to_an_unrecorded_run(
    cli_runner: CliRunner,
    paths: Paths,
    engagement,
    cli: FakeRuntime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "haibox.cli.execution_cmd._recorder_available", lambda runtime, name: False
    )

    result = invoke(cli_runner, paths, "run", "--transcript", "--", "whoami")

    assert result.exit_code == 0, result.output
    assert "unavailable" in result.output or "unavailable" in (result.stderr or "")
    assert EvidenceStore(paths.evidence_dir("demo")).list() == []
    assert not any("script" in call[1] for call in cli.called("exec_capture"))


def test_the_probe_uses_a_read_only_command(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    from haibox.cli.execution_cmd import _recorder_available

    _recorder_available(cli, "haibox-demo")

    calls = cli.called("exec_capture")
    assert calls[-1][1] == ("/bin/sh", "-c", "command -v script >/dev/null 2>&1")


def test_the_probe_failure_is_not_an_error(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    from haibox.cli.execution_cmd import _recorder_available

    # No container exists in this fake, so the probe raises inside the helper.
    assert _recorder_available(cli, "missing-container") is False


def test_shell_with_transcript_records_evidence(
    cli_runner: CliRunner,
    paths: Paths,
    cli: FakeRuntime,
    fixed_transcript_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engagement = _engagement(paths)
    runtime = RecordingRuntime(
        paths.workspace_dir(engagement.id) / "logs", b"$ whoami\nroot\n"
    )

    def factory(settings, on_command=None, *, network_profile=None, runner=None):
        del settings, runner, on_command, network_profile
        return runtime

    monkeypatch.setattr("haibox.cli.context.DockerCli", factory)
    monkeypatch.setattr(
        "haibox.cli.execution_cmd._recorder_available", lambda runtime, name: True
    )
    # The fake runtime has no interactive recorder; emulate the file and exit 0.
    def fake_interactive(name: str, command: list[str]) -> int:
        target = runtime.log_dir / Path(command[-1]).name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"$ whoami\nroot\n")
        return 0

    monkeypatch.setattr(runtime, "exec_interactive", fake_interactive)

    result = invoke(cli_runner, paths, "shell", "--transcript")

    assert result.exit_code == 0, result.output
    assert "transcript.captured" in _events(paths)
    entries = EvidenceStore(paths.evidence_dir(engagement.id)).list()
    assert [entry.tags for entry in entries] == [["transcript"]]


def test_shell_without_transcript_does_not_wrap(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(cli_runner, paths, "shell")

    assert result.exit_code == 0, result.output
    assert cli.called("exec_interactive")[0][1] == ("/bin/bash",)


def test_exploit_is_not_confirmed_by_the_global_yes(
    cli_runner: CliRunner, paths: Paths, engagement, cli: FakeRuntime
) -> None:
    result = invoke(
        cli_runner,
        paths,
        "--yes",
        "run",
        "--action-class",
        "exploit",
        "whoami",
        input_text="n\n",
    )

    assert result.exit_code == 1
    assert not cli.called("exec_capture")
    assert CommandLog(paths.commands_file("demo")).read() == []


def _engagement(paths: Paths):
    from haibox.engagement import EngagementManager

    paths.ensure()
    return EngagementManager(paths).create(
        "demo",
        name="Demo engagement",
        scope=_scope(),
        uid=TEST_UID,
        gid=TEST_GID,
        set_current=False,
    )


def _scope():
    from haibox.models import Scope

    return Scope(allowed=["10.10.20.5"], allowed_ports=[443])


def test_workspace_log_directory_is_private(
    cli_runner: CliRunner,
    paths: Paths,
    cli: FakeRuntime,
    fixed_transcript_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engagement = _engagement(paths)
    runtime = RecordingRuntime(paths.workspace_dir(engagement.id) / "logs", b"x\n")

    def factory(settings, on_command=None, *, network_profile=None, runner=None):
        del settings, runner, on_command, network_profile
        return runtime

    monkeypatch.setattr("haibox.cli.context.DockerCli", factory)
    monkeypatch.setattr(
        "haibox.cli.execution_cmd._recorder_available", lambda runtime, name: True
    )

    invoke(cli_runner, paths, "run", "--transcript", "--", "whoami")

    log_dir = paths.workspace_dir(engagement.id) / "logs"
    assert log_dir.stat().st_mode & 0o777 == 0o700


def test_a_planted_transcript_name_is_a_detected_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner that plants a link at the predicted name must not be followed."""

    planted = "run-20240101T000000Z-abcd.log"
    fresh = "run-20240101T000001Z-beef.log"
    # The generator returns the planted name twice, so the retry has to notice
    # the collision rather than assume a random name cannot be predicted.
    names = iter([planted, planted, fresh])
    monkeypatch.setattr(
        "haibox.transcript.transcript_name", lambda prefix="session": next(names)
    )
    directory = tmp_path / "logs"
    directory.mkdir()
    (directory / planted).symlink_to("/etc/passwd")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert reserve_name(dir_fd, "run") == fresh
    finally:
        os.close(dir_fd)
    # The planted entry is untouched and the claimed name is a real file.
    assert (directory / planted).is_symlink()
    assert not (directory / fresh).is_symlink()
    assert (directory / fresh).stat().st_size == 0


def test_purge_sweeps_the_pre_reservation_name_shape(tmp_path: Path) -> None:
    directory = tmp_path / "logs"
    directory.mkdir()
    stale = directory / "run-20240101T000000Z.log"
    stale.write_text("old\n", encoding="utf-8")
    os.utime(stale, (0, 0))
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert purge_stale(dir_fd, now=time.time()) == 1
    finally:
        os.close(dir_fd)
    assert not stale.exists()


def test_capture_removes_the_transcript_even_when_storage_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "logs"
    directory.mkdir()
    name = "run-20240101T000000Z-abcd.log"
    (directory / name).write_text("raw transcript\n", encoding="utf-8")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)

    def explode(*args, **kwargs):
        raise RuntimeError("storage bug")

    monkeypatch.setattr("haibox.transcript.EvidenceStore.add_bytes", explode)
    try:
        with pytest.raises(RuntimeError, match="storage bug"):
            capture(
                EvidenceStore(tmp_path / "evidence"),
                name,
                dir_fd=dir_fd,
            )
    finally:
        os.close(dir_fd)
    assert not (directory / name).exists()


def test_an_empty_recording_is_reported_and_removed(tmp_path: Path) -> None:
    """A reserved name the recorder never wrote to is not stored as evidence."""

    directory = tmp_path / "logs"
    directory.mkdir()
    name = "run-20240101T000000Z-abcd.log"
    (directory / name).write_bytes(b"")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    store = EvidenceStore(tmp_path / "evidence")
    try:
        result = capture(store, name, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)

    assert result.evidence is None
    assert result.removed is True
    assert result.error == "the recorder wrote nothing to the transcript"
    assert store.list() == []
    assert not (directory / name).exists()


def test_a_failed_unlink_is_reported_as_a_cleanup_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The warning names what happened, even when the recording was stored."""

    directory = tmp_path / "logs"
    directory.mkdir()
    name = "run-20240101T000000Z-abcd.log"
    (directory / name).write_text("raw\n", encoding="utf-8")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)

    real_unlink = os.unlink

    def unlink(target, *, dir_fd=None):
        if target == name:
            raise PermissionError("denied")
        return real_unlink(target, dir_fd=dir_fd)

    monkeypatch.setattr("haibox.transcript.os.unlink", unlink)
    try:
        result = capture(EvidenceStore(tmp_path / "evidence"), name, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)

    assert result.evidence is not None
    assert result.removed is False
    assert result.cleanup_error == "denied"
