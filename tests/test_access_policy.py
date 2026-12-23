import pytest
from pydantic import ValidationError

from adsentinel.collectors.access import (
    AccessMode,
    AccessPolicy,
)

AUTHORIZATION = "LAB-AUTH-001"


def test_secure_default_policy():
    policy = AccessPolicy(
        authorization_reference=AUTHORIZATION,
    )

    assert policy.mode == AccessMode.OFFLINE
    assert policy.read_only is True
    assert policy.least_privilege is True
    assert policy.credential_storage_allowed is False

    policy.validate_security_requirements()


@pytest.mark.parametrize("mode", list(AccessMode))
def test_supported_access_modes(mode):
    policy = AccessPolicy(
        mode=mode,
        authorization_reference=AUTHORIZATION,
    )

    policy.validate_security_requirements()

    assert policy.mode == mode


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        (
            {"read_only": False},
            "ADSentinel requires read-only access",
        ),
        (
            {"least_privilege": False},
            "Least-privilege access is required",
        ),
        (
            {"credential_storage_allowed": True},
            "Credential storage is prohibited",
        ),
    ],
)
def test_unsafe_policy_rejected(settings, message):
    policy = AccessPolicy(
        authorization_reference=AUTHORIZATION,
        **settings,
    )

    with pytest.raises(ValueError, match=message):
        policy.validate_security_requirements()


@pytest.mark.parametrize(
    "reference",
    [" ", "   ", "\t", "\n"],
)
def test_blank_authorization_rejected(reference):
    policy = AccessPolicy(
        authorization_reference=reference,
    )

    with pytest.raises(
        ValueError,
        match="Assessment authorization reference is required",
    ):
        policy.validate_security_requirements()


@pytest.mark.parametrize(
    "reference",
    ["", "x" * 201, None, 123],
)
def test_invalid_authorization_reference(reference):
    with pytest.raises(ValidationError):
        AccessPolicy(
            authorization_reference=reference,
        )


def test_missing_authorization_reference():
    with pytest.raises(ValidationError):
        AccessPolicy()


@pytest.mark.parametrize(
    "field",
    [
        "password",
        "username",
        "access_token",
        "private_key",
        "credential",
    ],
)
def test_credential_fields_rejected(field):
    with pytest.raises(ValidationError):
        AccessPolicy(
            authorization_reference=AUTHORIZATION,
            **{field: "synthetic-test-value"},
        )


@pytest.mark.parametrize(
    "settings",
    [
        {"read_only": "true"},
        {"least_privilege": 1},
        {"credential_storage_allowed": "false"},
    ],
)
def test_strict_boolean_validation(settings):
    with pytest.raises(ValidationError):
        AccessPolicy(
            authorization_reference=AUTHORIZATION,
            **settings,
        )


def test_policy_is_immutable():
    policy = AccessPolicy(
        authorization_reference=AUTHORIZATION,
    )

    with pytest.raises(ValidationError):
        policy.read_only = False


def test_unsupported_access_mode():
    with pytest.raises(ValidationError):
        AccessPolicy(
            authorization_reference=AUTHORIZATION,
            mode="unsupported",
        )


def test_policy_serialization():
    policy = AccessPolicy(
        authorization_reference=AUTHORIZATION,
    )

    serialized = policy.model_dump(mode="json")

    assert serialized == {
        "mode": "offline",
        "authorization_reference": AUTHORIZATION,
        "read_only": True,
        "least_privilege": True,
        "credential_storage_allowed": False,
    }


def test_policy_json_roundtrip():
    original = AccessPolicy(
        mode=AccessMode.ADMINISTRATOR_EXPORT,
        authorization_reference=AUTHORIZATION,
    )

    restored = AccessPolicy.model_validate_json(
        original.model_dump_json()
    )

    restored.validate_security_requirements()

    assert restored == original
