"""Scope validation, diff, and edit regressions.

A scope that loads but does not compile fails closed at match time, so the
write paths are tested for refusing invalid entries instead of freezing them.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haibox.engagement import EngagementManager
from haibox.errors import ScopeError
from haibox.models import Scope
from haibox.paths import Paths
from haibox.scope import diff_scopes, validate_scope
from tests.conftest import invoke


def _scope_file(tmp_path: Path, **scope: object) -> Path:
    path = tmp_path / "proposed.json"
    path.write_text(json.dumps(scope), encoding="utf-8")
    return path


def test_validate_normalises_entries_and_drops_duplicates() -> None:
    result = validate_scope(
        Scope(allowed=["10.10.20.5", "10.10.20.5", " Example.COM. "], excluded=["10.10.20.9"])
    )

    assert result.valid
    assert result.normalised.allowed == ["10.10.20.5", "example.com"]
    assert result.normalised.excluded == ["10.10.20.9"]
    assert any("duplicates" in warning for warning in result.warnings)


def test_validate_reports_uncompilable_entries() -> None:
    result = validate_scope(Scope(allowed=["10.10.20.0/33", "*.b*d.example", "bad host"]))

    assert not result.valid
    assert len(result.errors) == 3


def test_validate_requires_an_allow_entry_unless_allowed() -> None:
    scope = Scope(excluded=["10.0.0.0/8"])

    assert not validate_scope(scope).valid
    assert validate_scope(scope, allow_empty=True).valid


def test_validate_warns_when_an_exclusion_shadows_an_allowance() -> None:
    result = validate_scope(Scope(allowed=["10.10.20.5"], excluded=["10.10.20.5"]))

    assert result.valid
    assert any("unreachable" in warning for warning in result.warnings)


def test_diff_reports_additions_and_removals() -> None:
    current = Scope(allowed=["10.10.20.5"], allowed_ports=[443])
    proposed = Scope(allowed=["10.10.20.6"], allowed_ports=[8443])

    diff = diff_scopes(current, proposed)

    assert diff.changed
    assert diff.added == ("10.10.20.6",)
    assert diff.removed == ("10.10.20.5",)
    assert diff.added_ports == (8443,)
    assert diff.removed_ports == (443,)


def test_diff_rejects_an_uncompilable_scope() -> None:
    with pytest.raises(ScopeError):
        diff_scopes(Scope(), Scope(allowed=["10.0.0.0/99"]))


def test_scope_validate_cli_accepts_a_valid_file(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.7"])

    result = invoke(cli_runner, prepared_paths, "scope", "validate", "--file", str(proposed))

    assert result.exit_code == 0, result.output
    assert "is valid" in result.output


def test_scope_validate_cli_fails_on_an_invalid_file(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.0/33"])

    result = invoke(cli_runner, prepared_paths, "scope", "validate", "--file", str(proposed))

    assert result.exit_code == 1
    assert "error:" in result.output


def test_scope_validate_json(prepared_paths: Paths, engagement, cli_runner) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.7"])

    result = invoke(
        cli_runner, prepared_paths, "--json", "scope", "validate", "--file", str(proposed)
    )

    assert result.exit_code == 0, result.output
    assert '"valid": true' in result.output.lower()


def test_scope_edit_applies_and_audits(prepared_paths: Paths, engagement, cli_runner) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.7"], allowed_ports=[443])

    result = invoke(
        cli_runner,
        prepared_paths,
        "scope",
        "edit",
        "demo",
        "--file",
        str(proposed),
        "--yes",
    )

    assert result.exit_code == 0, result.output
    manager = EngagementManager(prepared_paths)
    assert manager.scope("demo").allowed == ["10.10.20.7"]
    assert json.loads(prepared_paths.scope_file("demo").read_text())["allowed"] == ["10.10.20.7"]
    assert manager.load("demo").scope.allowed == ["10.10.20.7"]
    events = [
        json.loads(line)["event"]
        for line in prepared_paths.engagement_audit_file("demo").read_text().splitlines()
    ]
    assert "scope.edited" in events


def test_scope_edit_refuses_an_invalid_file_and_keeps_the_old_scope(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.0/33"])
    before = prepared_paths.scope_file("demo").read_text()

    result = invoke(
        cli_runner, prepared_paths, "scope", "edit", "demo", "--file", str(proposed), "--yes"
    )

    assert result.exit_code == 1
    assert "not written" in result.output
    assert prepared_paths.scope_file("demo").read_text() == before


def test_scope_edit_reports_no_change(prepared_paths: Paths, engagement, cli_runner) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.5"], allowed_ports=[443])

    result = invoke(
        cli_runner, prepared_paths, "scope", "edit", "demo", "--file", str(proposed), "--yes"
    )

    assert result.exit_code == 0, result.output
    assert "no change" in result.output


def test_diff_separates_widening_from_narrowing() -> None:
    current = Scope(allowed=["10.10.20.5"], excluded=[], allowed_ports=[443])
    proposed = Scope(
        allowed=["10.10.20.5", "10.10.20.6"], excluded=["10.10.20.9"], allowed_ports=[443]
    )

    diff = diff_scopes(current, proposed)

    assert diff.added_allowed == ("10.10.20.6",)
    assert diff.added_excluded == ("10.10.20.9",)
    # An added exclusion narrows, and a removed exclusion widens; the display
    # must not call both "added".
    assert diff.added == ("10.10.20.6", "10.10.20.9")
    narrowed = diff_scopes(proposed, current)
    assert narrowed.removed_allowed == ("10.10.20.6",)
    assert narrowed.removed_excluded == ("10.10.20.9",)


def test_scope_diff_exits_one_when_scopes_differ(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.6"])

    result = invoke(cli_runner, prepared_paths, "scope", "diff", str(proposed))

    assert result.exit_code == 1
    assert "10.10.20.6" in result.output


def test_scope_diff_exits_zero_when_identical(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    proposed = _scope_file(prepared_paths.data_dir, allowed=["10.10.20.5"], allowed_ports=[443])

    result = invoke(cli_runner, prepared_paths, "scope", "diff", str(proposed))

    assert result.exit_code == 0, result.output
    assert "no differences" in result.output


def test_scope_diff_json_splits_widening_from_narrowing(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    """`added` alone cannot say whether the change widens or narrows."""

    proposed = _scope_file(
        prepared_paths.data_dir,
        allowed=["10.10.20.6"],
        excluded=["10.10.20.7"],
        allowed_ports=[443],
    )

    # --json is a root option and has to come before the subcommand.
    result = invoke(cli_runner, prepared_paths, "--json", "scope", "diff", str(proposed))

    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert payload["added_allowed"] == ["10.10.20.6"]
    assert payload["removed_allowed"] == ["10.10.20.5"]
    assert payload["added_excluded"] == ["10.10.20.7"]
    assert payload["removed_excluded"] == []


def test_a_port_added_to_an_existing_allow_list_reads_as_a_widening(
    prepared_paths: Paths, engagement, cli_runner
) -> None:
    """`[443]` -> `[443, 80]` allows a destination that was refused before."""

    proposed = _scope_file(
        prepared_paths.data_dir, allowed=["10.10.20.5"], allowed_ports=[443, 80]
    )

    result = invoke(cli_runner, prepared_paths, "scope", "diff", str(proposed))

    assert result.exit_code == 1
    assert "port allowed" in result.output
    assert "restriction introduced" not in result.output


def test_the_first_port_entry_reads_as_a_restriction(capsys) -> None:
    """`[]` -> `[443]` refuses every destination on another port."""

    from haibox.cli.scope_cmd import _report_diff
    from haibox.scope import ScopeDiff

    diff = ScopeDiff(
        added=(),
        removed=(),
        added_ports=(443,),
        removed_ports=(),
        notes_changed=False,
        added_allowed=("10.10.20.6",),
    )

    _report_diff(diff, had_port_list=False)

    output = capsys.readouterr().out
    assert "restriction introduced" in output
