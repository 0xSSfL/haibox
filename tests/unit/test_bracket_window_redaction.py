"""Regressions for bracket typos, window enforcement, and credential redaction.

Four defects were found after ADR-0013..0016 landed:

* ``strip("[]")`` repaired an unbalanced bracket into a different address,
  which the network layer then refused — so the file said something the
  operator never wrote and the two layers disagreed;
* the authorisation window gated 11 CLI call sites but not ``ScopeMatcher``
  itself, so ``scope check`` answered "allowed" for an expired engagement;
* ``network_rules`` compiled a full allowlist for an expired scope;
* ``curl -u admin:hunter2`` kept the password in the command log, the audit
  log, and any transcript.

Each test below fails against the pre-fix source; the parity test compares the
*stored* form, because a normaliser that changes meaning is invisible to a
parity test that feeds both layers the raw entry.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from haibox.errors import ScopeError
from haibox.matching import (
    ScopeRules,
    TargetMatcher,
    normalise_host,
    parse_target,
    strip_brackets,
)
from haibox.models import Scope
from haibox.policy.nftables import _VERDICTS, _parse_priority
from haibox.policy.scope_rules import classify_entry, network_rules
from haibox.scope import ScopeMatcher, validate_scope, window_problem
from haibox.utils.redact import REDACTED, redact_args, redact_text

_PAST = datetime(2020, 1, 1, tzinfo=UTC)
_FUTURE = datetime(2099, 1, 1, tzinfo=UTC)
_NOW = datetime(2026, 11, 28, tzinfo=UTC)


# ---------------------------------------------------------------------------
# 1. Brackets: refuse a typo, never repair it into a different address
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "entry",
    [
        "[2001:db8::1:443",  # the reported defect: a missing ']' became an address
        "[2001:db8::1",
        "[::1",
        "[10.0.0.1",
        "[10.0.0.5:8080",
        "[example.com",
        "]2001:db8::1[",
        "]]10.0.0.1[",
    ],
)
def test_an_unbalanced_bracket_is_refused_not_repaired(entry: str) -> None:
    """A typo must fail, not be silently rewritten into a valid entry.

    ``strip("[]")`` deleted any number of bracket characters from either end.
    ``[2001:db8::1:443`` was stored as ``2001:db8::1:443`` — a *different
    address*, allowed on every port — while ``classify_entry`` refused the
    same entry.  The scope file therefore recorded something the operator
    never wrote, and the advisory and network layers disagreed.
    """

    with pytest.raises(ScopeError):
        strip_brackets(entry)
    with pytest.raises(ScopeError):
        parse_target(entry)

    result = validate_scope(Scope(allowed=[entry]), allow_empty=True)
    assert not result.valid, f"{entry!r} was repaired into {result.normalised.allowed}"
    assert result.normalised.allowed == []
    assert classify_entry(entry) is None


@pytest.mark.parametrize(
    ("entry", "expected_host", "expected_port"),
    [
        ("[2001:db8::1]:443", "2001:db8::1", 443),
        ("[::1]:443", "::1", 443),
        ("[::1]", "::1", None),
        ("https://[2001:db8::1]:8443/x", "2001:db8::1", 8443),
    ],
)
def test_a_matched_bracket_pair_still_works(
    entry: str, expected_host: str, expected_port: int | None
) -> None:
    """The rejection must not cost a legitimate bracketed entry."""

    parsed = parse_target(entry)
    assert (parsed.host, parsed.port) == (expected_host, expected_port)

    result = validate_scope(Scope(allowed=[entry]), allow_empty=True)
    assert result.valid, result.errors
    assert result.normalised.allowed


@pytest.mark.parametrize(
    "entry",
    [
        "2001:db8::1",
        "[2001:db8::1]:443",
        "::1",
        "[::1]",
        "10.0.0.0/24",
        "10.0.0.1",
        "example.com:443",
        "*.example.com:443",
        "https://[2001:db8::1]:8443/x",
    ],
)
def test_the_stored_entry_is_never_wider_than_the_typed_one(entry: str) -> None:
    """Parity has to hold for what is written, not only for what was typed."""

    result = validate_scope(Scope(allowed=[entry]), allow_empty=True)
    assert result.valid, result.errors
    stored = result.normalised.allowed[0]
    typed_rule = classify_entry(entry)
    stored_rule = classify_entry(stored)
    assert stored_rule is not None or typed_rule is None
    if typed_rule is not None and stored_rule is not None:
        assert (typed_rule.family, typed_rule.value, typed_rule.port) == (
            stored_rule.family,
            stored_rule.value,
            stored_rule.port,
        ), f"{entry!r} normalised to {stored!r}, changing what it enforces"


def test_normalise_host_accepts_a_matched_pair_but_no_stray_brackets() -> None:
    assert normalise_host("[::1]") == "::1"
    assert "[" not in normalise_host("[example.com]")
    for host in ("[::1", "::1]", "]]example.com[", "[[::1]]"):
        with pytest.raises(ScopeError, match="unbalanced bracket"):
            normalise_host(host)


# ---------------------------------------------------------------------------
# 2. The authorisation window denies at the matcher and at the network layer
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "scope",
    [
        Scope(allowed=["10.0.0.5"], expires=_PAST),
        Scope(allowed=["10.0.0.5"], not_before=_FUTURE),
    ],
)
def test_a_closed_window_denies_in_the_matcher(scope: Scope) -> None:
    """``scope check`` is documented to gate a script like the runtime does.

    Before this, it answered "allowed" for every target of an expired
    engagement because the window was checked only in the CLI runner gates.
    """

    decision = ScopeMatcher(scope, now=_NOW).check("10.0.0.5")
    assert decision.allowed is False
    assert "scope authorisation" in decision.reason


@pytest.mark.parametrize(
    "scope",
    [
        Scope(allowed=["10.0.0.5"], expires=_PAST),
        Scope(allowed=["10.0.0.5"], not_before=_FUTURE),
    ],
)
def test_a_closed_window_refuses_to_compile_an_allowlist(scope: Scope) -> None:
    """An expired scope must not produce a complete nftables allowlist.

    Returning an *empty* allowlist would be wrong too: it looks like a scope
    that authorises nothing, which a caller can treat as a normal fail-closed
    state and start a runner anyway.
    """

    with pytest.raises(ScopeError, match="scope authorisation"):
        network_rules(scope, reject_hostnames=True, now=_NOW)


def test_an_open_window_matches_as_before() -> None:
    scope = Scope(
        allowed=["10.0.0.5"],
        not_before=_NOW - timedelta(days=1),
        expires=_NOW + timedelta(days=1),
    )

    assert ScopeMatcher(scope, now=_NOW).check("10.0.0.5").allowed is True
    assert window_problem(scope, _NOW) is None
    assert network_rules(scope, now=_NOW).allowed


def test_a_scope_without_a_window_is_unchanged() -> None:
    """Every scope written before the lifecycle existed stays valid."""

    scope = Scope(allowed=["10.0.0.5"])

    assert window_problem(scope, _NOW) is None
    assert ScopeMatcher(scope, now=_NOW).check("10.0.0.5").allowed is True
    assert network_rules(scope, now=_NOW).allowed


def test_the_proxy_rules_from_a_file_honour_the_window() -> None:
    """The egress proxy builds rules from raw JSON, without pydantic.

    A proxy that ignored the window would keep forwarding traffic for an
    engagement the platform had already refused to start.
    """

    rules = ScopeRules.from_mapping(
        {"allowed": ["10.0.0.5"], "expires": _PAST.isoformat()}, now=_NOW
    )
    assert rules.window_problem is not None
    assert TargetMatcher(rules).check("10.0.0.5").allowed is False

    open_rules = ScopeRules.from_mapping(
        {"allowed": ["10.0.0.5"], "expires": _FUTURE.isoformat()}, now=_NOW
    )
    assert open_rules.window_problem is None
    assert TargetMatcher(open_rules).check("10.0.0.5").allowed is True


def test_the_proxy_refuses_a_naive_window_timestamp() -> None:
    """A window two readers disagree about is not a window."""

    with pytest.raises(ScopeError, match="UTC offset"):
        ScopeRules.from_mapping(
            {"allowed": ["10.0.0.5"], "expires": "2027-01-01T00:00:00"}, now=_NOW
        )


def test_the_egress_policy_refuses_an_expired_scope() -> None:
    from haibox.egress import EgressPolicy

    policy = EgressPolicy(
        ScopeRules.from_mapping(
            {"allowed": ["10.0.0.5"], "expires": _PAST.isoformat()}, now=_NOW
        )
    )
    decision = policy.check("10.0.0.5", 443)
    assert decision.allowed is False
    assert "expired" in decision.reason


def test_rules_built_from_a_scope_model_honour_the_window() -> None:
    """``EgressPolicy`` also accepts a platform Scope directly.

    Without this, a caller that passed the model instead of raw JSON could
    bypass the window entirely.
    """

    rules = ScopeRules.from_scope(Scope(allowed=["10.0.0.5"], expires=_PAST), now=_NOW)
    assert rules.window_problem is not None
    assert TargetMatcher(rules).check("10.0.0.5").allowed is False


# ---------------------------------------------------------------------------
# 3. Credentials in -u/--user must not reach the command or audit log
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "argv",
    [
        ["curl", "-u", "admin:hunter2", "https://example.test"],
        ["curl", "-U", "admin:hunter2", "https://example.test"],
        ["curl", "--user", "admin:hunter2", "https://example.test"],
        ["curl", "--username", "admin:hunter2", "https://example.test"],
        ["curl", "--login", "admin:hunter2", "https://example.test"],
        ["curl", "--user=admin:hunter2", "https://example.test"],
        ["curl", "-u=admin:hunter2", "https://example.test"],
        ["netexec", "smb", "10.0.0.5", "-u", "admin:hunter2"],
    ],
)
def test_a_user_credential_never_reaches_the_command_log(argv: list[str]) -> None:
    redacted = redact_args(argv)

    assert "hunter2" not in " ".join(redacted)
    # The inline forms keep the flag and redact only its value; the separate
    # forms replace the value with the token.  Both hide the credential.
    assert "***REDACTED***" in " ".join(redacted)


@pytest.mark.parametrize(
    "argv",
    [
        ["nmap", "-p", "443", "10.0.0.5"],  # -p means port here
        ["curl", "--user-agent", "haibox/1.0", "https://example.test"],
        ["curl", "--url", "https://example.test"],
    ],
)
def test_ordinary_flags_are_not_over_redacted(argv: list[str]) -> None:
    """Over-redaction hides legitimate evidence; it is not a free win."""

    assert redact_args(argv) == argv


def test_inline_user_credential_is_redacted_in_text() -> None:
    text = "curl --user=admin:hunter2 https://example.test"
    result = redact_text(text)

    assert "hunter2" not in result
    assert REDACTED in result


def test_the_password_flag_still_works() -> None:
    """The new short aliases must not break the existing long flags."""

    assert redact_args(["tool", "--password", "hunter2"]) == [
        "tool",
        "--password",
        "***REDACTED***",
    ]


# ---------------------------------------------------------------------------
# 4. nftables listing parser: nat priorities and masquerade verdict
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("filter", 0),
        ("filter 0", 0),
        ("filter - 10", -10),
        ("filter + 5", 5),
        ("srcnat - 10", -10),
        ("dstnat + 5", 5),
        ("mangle - 150", -150),
        ("security 50", 50),
        ("0", 0),
        ("-10", -10),
    ],
)
def test_priority_parsing_reads_every_base_family(text: str, expected: int) -> None:
    """A nat-chain verification must not silently read priority as unknown."""

    assert _parse_priority(text) == expected


@pytest.mark.parametrize("text", ["bogus 5", "filter abc", "", "srcnat - x"])
def test_an_unknown_priority_is_still_unknown(text: str) -> None:
    assert _parse_priority(text) is None


def test_masquerade_is_recognised_as_a_verdict() -> None:
    """Without this the shared parser cannot read a nat chain at all."""

    assert "masquerade" in _VERDICTS
