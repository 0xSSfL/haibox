"""Command log and its link into the audit chain (A2)."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from haibox.audit import AuditLog
from haibox.commandlog import CommandLog
from haibox.errors import AuditError
from haibox.utils.redact import REDACTED, redact_args, redact_text


def _log(tmp_path: Path) -> CommandLog:
    return CommandLog(tmp_path / "commands.jsonl")


def _append(log: CommandLog, **kwargs):
    defaults = {
        "engagement": "demo",
        "container": "haibox-demo",
        "argv": ["nmap", "-sV", "10.10.20.5"],
        "action_class": "enumerate",
        "scope_decision": {"skipped": False},
        "exit_code": 0,
        "duration_ms": 12,
    }
    return log.append(**{**defaults, **kwargs})


def test_entries_form_a_hash_chain(tmp_path: Path) -> None:
    log = _log(tmp_path)
    first = _append(log)
    second = _append(log, argv=["whoami"])

    assert (first.seq, second.seq) == (1, 2)
    assert first.prev_hash == "0" * 64
    assert second.prev_hash == first.hash
    assert first.id != second.id

    verification = log.verify()
    assert verification.valid
    assert verification.entries == 2
    assert verification.last_hash == second.hash


def test_argv_and_decision_are_redacted(tmp_path: Path) -> None:
    log = _log(tmp_path)
    entry = _append(
        log,
        argv=["curl", "--password", "hunter2", "https://a:b@10.10.20.5"],
        scope_decision={"reason": "token=hunter2"},
    )

    argv = json.dumps(entry.argv)
    assert "hunter2" not in argv
    assert "a:b@" not in argv
    assert REDACTED in argv
    # The shape of the vector is preserved so the entry is still readable.
    assert entry.argv[0] == "curl"
    assert entry.argv[2] == "***REDACTED***"
    assert "hunter2" not in json.dumps(entry.scope_decision)


def test_edited_entry_breaks_the_chain(tmp_path: Path) -> None:
    log = _log(tmp_path)
    _append(log)
    _append(log, argv=["whoami"])

    lines = log.path.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    payload["exit_code"] = 99
    lines[0] = json.dumps(payload)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verification = log.verify()
    assert not verification.valid
    assert "invalid hash" in (verification.error or "")


def test_audit_reference_to_a_missing_entry_is_refused(tmp_path: Path) -> None:
    log = _log(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    _append(log)

    audit.append(
        "command.executed",
        engagement="demo",
        data={"command_id": "cmd-000009-ffffffff", "command_hash": "f" * 64},
    )

    verification = log.verify(audit)
    assert not verification.valid
    assert not verification.audit_linked
    assert "does not match its hash" in (verification.error or "")


def test_a_misdirected_back_link_is_refused(tmp_path: Path) -> None:
    log = _log(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    first = _append(log)
    second = _append(log)

    # A correct hash next to the wrong id, the wrong sequence, or the wrong
    # engagement would still resolve; each must be checked.
    audit.append(
        "command.executed",
        engagement="demo",
        data={"command_id": first.id, "command_hash": second.hash, "command_seq": 2},
    )

    verification = log.verify(audit)
    assert not verification.valid
    assert "does not match its hash" in (verification.error or "")

    audit = AuditLog(tmp_path / "audit2.jsonl")
    audit.append(
        "command.executed",
        engagement="demo",
        data={"command_id": first.id, "command_hash": first.hash, "command_seq": 2},
    )
    assert "sequence" in (log.verify(audit).error or "")

    audit = AuditLog(tmp_path / "audit3.jsonl")
    audit.append(
        "command.executed",
        engagement="other",
        data={"command_id": first.id, "command_hash": first.hash},
    )
    assert "disagree" in (log.verify(audit).error or "")


def test_rows_from_before_the_command_log_are_history_not_broken_links(
    tmp_path: Path,
) -> None:
    """`de100da` wrote command.executed with only a container and argv."""

    log = _log(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    entry = _append(log)

    audit.append(
        "command.executed",
        engagement="demo",
        data={"container": "haibox-demo", "command": ["nmap", "10.10.20.5"]},
    )
    audit.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
        },
    )

    verification = log.verify(audit)
    assert verification.valid, verification.error
    assert verification.audit_linked


def test_audit_back_links_are_required(tmp_path: Path) -> None:
    log = _log(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    first = _append(log)
    second = _append(log, argv=["whoami"])

    audit.append(
        "command.executed",
        engagement="demo",
        data={"command_id": first.id, "command_hash": first.hash},
    )

    verification = log.verify(audit)
    assert not verification.valid
    assert not verification.audit_linked
    assert second.id in (verification.error or "")

    audit.append(
        "command.executed",
        engagement="demo",
        data={"command_id": second.id, "command_hash": second.hash},
    )
    assert log.verify(audit).valid


def test_duplicate_audit_reference_is_refused(tmp_path: Path) -> None:
    log = _log(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    entry = _append(log)
    for _ in range(2):
        audit.append(
            "command.executed",
            engagement="demo",
            data={"command_id": entry.id, "command_hash": entry.hash},
        )

    verification = log.verify(audit)
    assert not verification.valid
    assert "exactly one" in (verification.error or "")


def test_symlinked_log_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "target.jsonl"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "commands.jsonl"
    link.symlink_to(target)

    with pytest.raises(AuditError, match="symbolic link"):
        CommandLog(link).read()


def test_log_file_is_private(tmp_path: Path) -> None:
    log = _log(tmp_path)
    _append(log)
    assert log.path.stat().st_mode & 0o777 == 0o600


def test_a_flag_and_its_value_are_both_redacted() -> None:
    assert redact_args(["tool", "--token", "abc123"]) == ["tool", "--token", REDACTED]
    assert redact_args(["tool", "--token=abc123"]) == ["tool", f"--token={REDACTED}"]
    assert redact_args(["tool", "-p", "443"]) == ["tool", "-p", "443"]


def test_the_same_names_are_redacted_wherever_they_appear() -> None:
    # The argv parser and the text patterns share one name list, so a long form
    # and a short form cannot drift apart.
    assert redact_args(["tool", "--passwd", "hunter2"]) == ["tool", "--passwd", REDACTED]
    assert redact_args(["tool", "--passphrase", "hunter2"]) == [
        "tool",
        "--passphrase",
        REDACTED,
    ]
    text = "curl --passphrase hunter2 --api_key=abc"
    assert "hunter2" not in redact_text(text)
    assert "abc" not in redact_text(text).replace(REDACTED, "")


def test_an_inline_value_is_redacted_in_full() -> None:
    # A value with spaces is still one argv element.
    assert redact_args(["tool", "--password=my secret"]) == [
        "tool",
        f"--password={REDACTED}",
    ]


def test_a_missing_value_does_not_swallow_the_next_flag() -> None:
    assert redact_args(["tool", "--token", "--port", "443"]) == [
        "tool",
        "--token",
        "--port",
        "443",
    ]


def test_a_numeric_value_is_still_a_value() -> None:
    assert redact_args(["tool", "--password", "123456"]) == ["tool", "--password", REDACTED]


def test_two_sensitive_flags_do_not_expose_the_second_value() -> None:
    # The first flag has no value; the second must still be recognised.
    assert redact_args(["tool", "--token", "--password", "hunter2"]) == [
        "tool",
        "--token",
        "--password",
        REDACTED,
    ]


def test_a_shell_quoted_value_is_redacted_whole() -> None:
    # A transcript wrapper passes the command as one shell string, so the text
    # redaction has to delimit shell words, not stop at the first space.
    cases = [
        "curl --password 'my secret' https://x",
        'curl --password="my secret" https://x',
        "curl --passphrase 'my secret' https://x",
        # shlex writes an apostrophe inside a value as adjacent segments; build
        # the case with shlex so the literal cannot drift from what it produces.
        f"tool --password {shlex.join([chr(105) + chr(116) + chr(39) + 's secret'])} -o out",
        # An escaped quote must not end the value.
        'tool --password "say \\"hi\\" there" x',
    ]
    for text in cases:
        redacted = redact_text(text)
        assert "secret" not in redacted, text
        assert "hi" not in redacted, text
        assert REDACTED in redacted, text


def test_a_quoted_whole_argument_is_redacted() -> None:
    """`shlex.join` quotes the whole word when an inline value contains a space."""

    text = shlex.join(["tool", "--password=sample value"])
    assert text == "tool '--password=sample value'"
    redacted = redact_text(text)
    assert "sample" not in redacted
    assert "value" not in redacted


def test_a_quoted_dash_value_is_a_value_but_a_bare_option_is_not() -> None:
    # `--password -abc` is ambiguous, so the flag is kept and nothing hidden;
    # `--password '-abc'` was quoted on purpose and is the value.
    assert "secret" not in redact_text("tool --password '-abc secret'")
    assert "abc" not in redact_text("tool --password '-abc'")
    assert redact_text("tool --password -abc") == "tool --password -abc"


def test_a_flag_at_the_end_of_a_transcript_line_does_not_eat_the_next_line() -> None:
    text = "tool --token\n[+] host is up\ntool --password abc\n"
    redacted = redact_text(text)

    assert "[+] host is up" in redacted
    assert "abc" not in redacted


def test_an_unterminated_value_is_redacted_to_the_end() -> None:
    redacted = redact_text("tool --password 'unterminated secret")

    assert "secret" not in redacted
    assert REDACTED in redacted


def test_a_missing_credential_value_does_not_consume_the_next_option() -> None:
    # `--token` has no value; `--port 443` is a real option and must survive so
    # the next flag's value is still redacted.
    assert redact_text("tool --token --port 443") == "tool --token --port 443"
    assert redact_text("tool --token --password abc") == (
        "tool --token --password ***REDACTED***"
    )


def test_a_broken_audit_chain_voids_every_back_link(tmp_path: Path) -> None:
    """A self-consistent command log proves nothing over a rewritten audit log."""

    log = AuditLog(tmp_path / "audit.jsonl")
    commands = CommandLog(tmp_path / "commands.jsonl")
    entry = commands.append(
        engagement="demo",
        container="haibox-demo",
        argv=["nmap", "-sV", "10.10.0.5"],
        action_class="enumerate",
        exit_code=0,
    )
    log.append(
        "command.executed",
        engagement="demo",
        data={
            "command_id": entry.id,
            "command_seq": entry.seq,
            "command_hash": entry.hash,
        },
    )
    assert commands.verify(log).valid

    # Rewrite the audit row so the chain no longer validates, keeping the link.
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    rows[0]["data"]["command_hash"] = "0" * 64
    (tmp_path / "audit.jsonl").write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )

    verification = commands.verify(log)
    assert not verification.valid
    assert "audit chain" in verification.error


def test_a_row_that_lost_its_link_fields_is_not_skipped(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    commands = CommandLog(tmp_path / "commands.jsonl")
    commands.append(
        engagement="demo",
        container="haibox-demo",
        argv=["nmap", "-sV", "10.10.0.5"],
        action_class="enumerate",
        exit_code=0,
    )
    # Shaped like the pre-command-log rows except for one extra field, which is
    # exactly what an edit would leave behind.
    log.append(
        "command.executed",
        engagement="demo",
        data={"container": "haibox-demo", "command": ["nmap"], "action_class": "enumerate"},
    )

    verification = commands.verify(log)

    assert not verification.valid
    assert "not a legacy row" in verification.error


def test_an_undecodable_command_log_is_an_error_not_a_crash(tmp_path: Path) -> None:
    from haibox.errors import AuditError

    path = tmp_path / "commands.jsonl"
    path.write_bytes(b"\xff\xfe not utf-8\n")

    with pytest.raises(AuditError, match="cannot read command log"):
        CommandLog(path).read()
