"""Unit tests for the restricted AI broker enforcement core (ADR-0020).

These tests exercise the policy and the credential mechanics that a future
broker socket would sit on top of.  They never touch Docker and never start
a socket: the point is to prove the *decisions*, deny by default.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from haibox.broker import (
    ALLOWED_OPERATIONS,
    BrokerCredential,
    BrokerPolicy,
    BrokerRequest,
    broker_policy_for,
    hash_token,
    load_token_digest,
    require_broker_request,
    verify_request_token,
)
from haibox.errors import ValidationError
from haibox.models import ActionClass, action_class_at_most, action_class_rank

# --------------------------------------------------------------- action class


def test_action_class_order_is_least_to_most_destructive() -> None:
    assert action_class_rank(ActionClass.read_only) == 0
    assert action_class_rank(ActionClass.enumerate) == 1
    assert action_class_rank(ActionClass.vulnerability_check) == 2
    assert action_class_rank(ActionClass.exploit) == 3


def test_at_most_is_inclusive_and_ordered() -> None:
    assert action_class_at_most(ActionClass.read_only, ActionClass.exploit)
    assert action_class_at_most(ActionClass.exploit, ActionClass.exploit)
    assert action_class_at_most(ActionClass.enumerate, ActionClass.vulnerability_check)
    assert not action_class_at_most(ActionClass.exploit, ActionClass.vulnerability_check)
    assert not action_class_at_most(ActionClass.vulnerability_check, ActionClass.enumerate)


# -------------------------------------------------------------------- policy


def test_policy_refuses_an_exploit_ceiling() -> None:
    with pytest.raises(ValidationError):
        BrokerPolicy(engagement_id="demo", ceiling=ActionClass.exploit)


def test_policy_refuses_a_mutating_operation_in_the_allowlist() -> None:
    with pytest.raises(ValidationError):
        BrokerPolicy(engagement_id="demo", approved_operations=("secret.read",))


def test_policy_refuses_an_invalid_engagement_id() -> None:
    with pytest.raises(ValidationError):
        BrokerPolicy(engagement_id="../escape")


def test_default_policy_allows_only_listed_operations() -> None:
    policy = BrokerPolicy(engagement_id="demo")
    allowed = BrokerRequest("demo", "run", ActionClass.enumerate)
    assert policy.authorize_operation(allowed).allowed
    for operation in ("container.rm", "secret.read", "audit.reveal", "nope"):
        request = BrokerRequest("demo", operation)
        decision = policy.authorize_operation(request)
        assert not decision.allowed
        assert decision.code == "operation_not_allowed"


def test_mutating_operations_are_never_in_the_default_allowlist() -> None:
    for operation in ("engagement.destroy", "container.create", "container.rm"):
        assert operation not in ALLOWED_OPERATIONS


def test_policy_never_allows_exploit_even_under_a_permissive_ceiling() -> None:
    policy = BrokerPolicy(engagement_id="demo", ceiling=ActionClass.vulnerability_check)
    request = BrokerRequest("demo", "run", ActionClass.exploit)
    decision = policy.authorize_action_class(request)
    assert not decision.allowed
    assert decision.code == "exploit_requires_human"


def test_policy_refuses_a_class_above_the_ceiling() -> None:
    policy = BrokerPolicy(engagement_id="demo", ceiling=ActionClass.enumerate)
    below = BrokerRequest("demo", "run", ActionClass.enumerate)
    above = BrokerRequest("demo", "run", ActionClass.vulnerability_check)
    assert policy.authorize_action_class(below).allowed
    decision = policy.authorize_action_class(above)
    assert not decision.allowed
    assert decision.code == "above_ceiling"


def test_policy_refuses_a_request_for_another_engagement() -> None:
    policy = BrokerPolicy(engagement_id="demo")
    decision = policy.authorize(BrokerRequest("other", "run"))
    assert not decision.allowed
    assert decision.code == "wrong_engagement"


def test_policy_authorize_checks_engagement_first_then_operation_then_class() -> None:
    policy = BrokerPolicy(engagement_id="demo", ceiling=ActionClass.read_only)
    # Wrong engagement wins even when the operation and class are also bad.
    assert policy.authorize(BrokerRequest("other", "nope", ActionClass.exploit)).code == (
        "wrong_engagement"
    )
    # Then operation before class.
    assert policy.authorize(BrokerRequest("demo", "nope", ActionClass.exploit)).code == (
        "operation_not_allowed"
    )
    # Then the class.
    assert policy.authorize(BrokerRequest("demo", "run", ActionClass.exploit)).code == (
        "exploit_requires_human"
    )


def test_broker_policy_for_uses_a_below_exploit_ceiling() -> None:
    class _Fake:
        id = "demo"

    policy = broker_policy_for(_Fake())  # type: ignore[arg-type]
    assert policy.engagement_id == "demo"
    assert policy.ceiling is ActionClass.vulnerability_check
    assert not action_class_at_most(ActionClass.exploit, policy.ceiling)


# ------------------------------------------------------------------- request


def test_request_refuses_a_nul_byte_in_argv() -> None:
    with pytest.raises(ValidationError):
        BrokerRequest("demo", "run", argv=("ok", "bad\x00arg"))


def test_request_refuses_an_invalid_operation() -> None:
    with pytest.raises(ValidationError):
        BrokerRequest("demo", "../escape")


# ------------------------------------------------------------------- token


def test_hash_token_is_a_sha256_hex_digest() -> None:
    digest = hash_token("secret")
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)
    assert hash_token("secret") == digest
    assert hash_token("other") != digest


def test_verify_request_token_is_constant_time_and_fail_closed() -> None:
    digest = hash_token("right")
    good = BrokerRequest("demo", "run", token="right")
    bad = BrokerRequest("demo", "run", token="wrong")
    missing = BrokerRequest("demo", "run", token="")
    assert verify_request_token(good, digest).allowed
    assert verify_request_token(bad, digest).code == "bad_token"
    assert verify_request_token(missing, digest).code == "missing_token"


def test_credential_writes_only_the_digest_with_private_mode(tmp_path: Path) -> None:
    token_file = tmp_path / "broker" / "token.sha256"
    cred = BrokerCredential.generate(token_file)
    mode = stat.S_IMODE(token_file.stat().st_mode)
    assert mode == 0o600
    # Only the digest is on disk; the token itself is not.
    contents = token_file.read_text(encoding="utf-8").strip()
    assert contents == hash_token(cred._token)
    assert cred._token not in contents
    assert cred.verify(cred._token)
    assert not cred.verify("nope")


def test_credential_repr_never_leaks_the_token(tmp_path: Path) -> None:
    cred = BrokerCredential.generate(tmp_path / "token.sha256")
    assert cred._token not in repr(cred)
    assert "<redacted>" in repr(cred)


def test_credential_refuses_to_overwrite_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "token.sha256"
    path.write_text("existing\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        BrokerCredential.generate(path)
    assert path.read_text(encoding="utf-8") == "existing\n"


def test_credential_does_not_follow_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("x\n", encoding="utf-8")
    link = tmp_path / "token.sha256"
    link.symlink_to(target)
    with pytest.raises(ValidationError):
        BrokerCredential.generate(link)
    assert target.read_text(encoding="utf-8") == "x\n"


def test_load_token_digest_refuses_a_loose_mode(tmp_path: Path) -> None:
    path = tmp_path / "token.sha256"
    path.write_text(hash_token("x") + "\n", encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(ValidationError):
        load_token_digest(path)


def test_load_token_digest_refuses_non_digest_content(tmp_path: Path) -> None:
    path = tmp_path / "token.sha256"
    path.write_text("not-a-digest\n", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(ValidationError):
        load_token_digest(path)


def test_load_token_digest_refuses_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        load_token_digest(tmp_path / "absent")


# -------------------------------------------------------- combined decision


def test_require_broker_request_checks_the_token_before_the_policy() -> None:
    digest = hash_token("right")
    policy = BrokerPolicy(engagement_id="demo")
    # A bad token on an otherwise fine request fails on the token.
    bad = BrokerRequest("demo", "run", ActionClass.read_only, token="wrong")
    assert require_broker_request(policy, bad, digest).code == "bad_token"
    # A good token on a forbidden operation fails on the policy.
    forbidden = BrokerRequest("demo", "container.rm", ActionClass.read_only, token="right")
    decision = require_broker_request(policy, forbidden, digest)
    assert not decision.allowed
    assert decision.code == "operation_not_allowed"
    # A good token on a fine request is allowed.
    fine = BrokerRequest("demo", "run", ActionClass.enumerate, token="right")
    assert require_broker_request(policy, fine, digest).allowed


def test_require_broker_request_never_allows_exploit_with_a_valid_token() -> None:
    digest = hash_token("right")
    policy = BrokerPolicy(engagement_id="demo")
    request = BrokerRequest("demo", "run", ActionClass.exploit, token="right")
    decision = require_broker_request(policy, request, digest)
    assert not decision.allowed
    assert decision.code == "exploit_requires_human"
