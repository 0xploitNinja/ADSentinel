import pytest
from pydantic import ValidationError

from adsentinel.collectors.control_applicability import (
    ApplicabilityStatus,
    ControlApplicability,
    ControlScope,
)
from adsentinel.collectors.evidence_scope import ScopeType

DOMAIN_CONTROL = "ADS-TEST-001"
CONTROLLER_CONTROL = "ADS-TEST-002"
SHARED_CONTROL = "ADS-TEST-003"
UNKNOWN_CONTROL = "ADS-TEST-004"


@pytest.fixture
def policy():
    return ControlApplicability(
        policy_version="0.1.0-test",
        assignments={
            DOMAIN_CONTROL: ControlScope.DOMAIN,
            CONTROLLER_CONTROL: ControlScope.DOMAIN_CONTROLLER,
            SHARED_CONTROL: ControlScope.BOTH,
        },
    )


def test_policy_version(policy):
    assert policy.policy_version == "0.1.0-test"


def test_assignment_count(policy):
    assert len(policy.assignments) == 3


@pytest.mark.parametrize(
    "control_id,scope_type,expected",
    (
        (
            DOMAIN_CONTROL,
            ScopeType.DOMAIN,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            DOMAIN_CONTROL,
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.NOT_APPLICABLE,
        ),
        (
            CONTROLLER_CONTROL,
            ScopeType.DOMAIN,
            ApplicabilityStatus.NOT_APPLICABLE,
        ),
        (
            CONTROLLER_CONTROL,
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            SHARED_CONTROL,
            ScopeType.DOMAIN,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            SHARED_CONTROL,
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            UNKNOWN_CONTROL,
            ScopeType.DOMAIN,
            ApplicabilityStatus.UNCLASSIFIED,
        ),
        (
            UNKNOWN_CONTROL,
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.UNCLASSIFIED,
        ),
    ),
)
def test_scope_applicability(
    policy,
    control_id,
    scope_type,
    expected,
):
    assert policy.evaluate(
        control_id,
        scope_type,
    ) == expected


@pytest.mark.parametrize(
    "control_id",
    (
        DOMAIN_CONTROL,
        CONTROLLER_CONTROL,
        SHARED_CONTROL,
        UNKNOWN_CONTROL,
    ),
)
def test_unknown_scope_is_unclassified(
    policy,
    control_id,
):
    assert policy.evaluate(
        control_id,
        ScopeType.UNKNOWN,
    ) == ApplicabilityStatus.UNCLASSIFIED


def test_empty_policy():
    policy = ControlApplicability(
        policy_version="0.1.0-test",
    )

    assert policy.assignments == {}

    assert policy.evaluate(
        DOMAIN_CONTROL,
        ScopeType.DOMAIN,
    ) == ApplicabilityStatus.UNCLASSIFIED


def test_valid_inventory(policy):
    policy.validate_inventory(
        (
            DOMAIN_CONTROL,
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
        ),
    )


def test_inventory_with_unclassified_controls(policy):
    policy.validate_inventory(
        (
            DOMAIN_CONTROL,
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
            UNKNOWN_CONTROL,
        ),
    )


def test_duplicate_inventory_rejected(policy):
    with pytest.raises(ValueError):
        policy.validate_inventory(
            (
                DOMAIN_CONTROL,
                DOMAIN_CONTROL,
                CONTROLLER_CONTROL,
                SHARED_CONTROL,
            ),
        )


def test_assignment_missing_from_inventory(policy):
    with pytest.raises(ValueError):
        policy.validate_inventory(
            (
                DOMAIN_CONTROL,
                CONTROLLER_CONTROL,
            ),
        )


def test_empty_inventory_with_assignments_rejected(policy):
    with pytest.raises(ValueError):
        policy.validate_inventory(())


def test_empty_policy_and_inventory():
    policy = ControlApplicability(
        policy_version="0.1.0-test",
    )

    policy.validate_inventory(())

    assert policy.unclassified_controls(()) == ()


def test_unclassified_controls(policy):
    result = policy.unclassified_controls(
        (
            DOMAIN_CONTROL,
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
            UNKNOWN_CONTROL,
        ),
    )

    assert result == (UNKNOWN_CONTROL,)


def test_no_unclassified_controls(policy):
    result = policy.unclassified_controls(
        (
            DOMAIN_CONTROL,
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
        ),
    )

    assert result == ()


def test_unclassified_controls_sorted(policy):
    result = policy.unclassified_controls(
        (
            "ADS-TEST-009",
            DOMAIN_CONTROL,
            "ADS-TEST-005",
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
            UNKNOWN_CONTROL,
        ),
    )

    assert result == (
        UNKNOWN_CONTROL,
        "ADS-TEST-005",
        "ADS-TEST-009",
    )


def test_all_controls_unclassified():
    policy = ControlApplicability(
        policy_version="0.1.0-test",
    )

    assert policy.unclassified_controls(
        (
            CONTROLLER_CONTROL,
            DOMAIN_CONTROL,
        ),
    ) == (
        DOMAIN_CONTROL,
        CONTROLLER_CONTROL,
    )


@pytest.mark.parametrize(
    "control_id",
    (
        "",
        " ",
        "TEST-001",
        "ads-test-001",
        "ADS-",
        " ADS-TEST-001",
        "ADS-TEST-001 ",
    ),
)
def test_invalid_control_identifier(control_id):
    with pytest.raises(ValidationError):
        ControlApplicability(
            policy_version="0.1.0-test",
            assignments={
                control_id: ControlScope.DOMAIN,
            },
        )


@pytest.mark.parametrize(
    "version",
    (
        "",
        "a" * 51,
        123,
        None,
    ),
)
def test_invalid_policy_version(version):
    with pytest.raises(ValidationError):
        ControlApplicability(
            policy_version=version,
        )


@pytest.mark.parametrize(
    "assignment",
    (
        "domain",
        "invalid",
        True,
        123,
        None,
    ),
)
def test_invalid_assignment_type(assignment):
    with pytest.raises(ValidationError):
        ControlApplicability(
            policy_version="0.1.0-test",
            assignments={
                DOMAIN_CONTROL: assignment,
            },
        )


def test_extra_fields_rejected():
    with pytest.raises(ValidationError):
        ControlApplicability(
            policy_version="0.1.0-test",
            unexpected=True,
        )


def test_policy_version_is_frozen(policy):
    with pytest.raises(ValidationError):
        policy.policy_version = "different-version"


def test_assignment_field_is_frozen(policy):
    with pytest.raises(ValidationError):
        policy.assignments = {}


def test_json_roundtrip(policy):
    restored = ControlApplicability.model_validate_json(
        policy.model_dump_json()
    )

    assert restored == policy
    assert restored.assignments == policy.assignments


def test_json_enum_deserialization():
    policy = ControlApplicability.model_validate_json(
        """
        {
            "policy_version": "0.1.0-test",
            "assignments": {
                "ADS-TEST-001": "domain",
                "ADS-TEST-002": "domain_controller",
                "ADS-TEST-003": "both"
            }
        }
        """
    )

    assert policy.assignments[DOMAIN_CONTROL] == (
        ControlScope.DOMAIN
    )

    assert policy.assignments[CONTROLLER_CONTROL] == (
        ControlScope.DOMAIN_CONTROLLER
    )

    assert policy.assignments[SHARED_CONTROL] == (
        ControlScope.BOTH
    )


def test_independent_policy_instances():
    first = ControlApplicability(
        policy_version="0.1.0-test",
    )

    second = ControlApplicability(
        policy_version="0.1.0-test",
    )

    assert first.assignments is not second.assignments


def test_evaluation_does_not_modify_policy(policy):
    original = policy.model_dump_json()

    policy.evaluate(
        DOMAIN_CONTROL,
        ScopeType.DOMAIN,
    )

    policy.evaluate(
        UNKNOWN_CONTROL,
        ScopeType.DOMAIN_CONTROLLER,
    )

    assert policy.model_dump_json() == original


def test_inventory_validation_does_not_modify_policy(policy):
    original = policy.model_dump_json()

    policy.validate_inventory(
        (
            DOMAIN_CONTROL,
            CONTROLLER_CONTROL,
            SHARED_CONTROL,
            UNKNOWN_CONTROL,
        ),
    )

    assert policy.model_dump_json() == original
