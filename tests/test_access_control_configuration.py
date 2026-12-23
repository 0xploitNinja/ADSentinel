import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.field_inventory import (
    get_configuration_inventory,
)
from adsentinel.core.baseline import (
    AccessControlBaseline,
    SecurityBaseline,
)
from adsentinel.core.configuration import (
    AccessControlPolicy,
    DomainConfiguration,
)

FIELDS = (
    "object_ownership_documented",
    "permission_baseline_documented",
    "permission_changes_authorized",
    "permission_inheritance_reviewed",
    "sensitive_object_access_reviewed",
    "ou_permissions_reviewed",
    "administrative_permissions_separated",
    "excessive_permissions_remediated",
    "permission_exceptions_governed",
    "permission_changes_monitored",
    "permission_revocation_verified",
    "permission_baseline_revalidated",
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_configuration_field_inventory():
    assert set(AccessControlPolicy.model_fields) == (
        set(FIELDS) | {"evidence_references"}
    )


def test_baseline_field_inventory():
    assert set(AccessControlBaseline.model_fields) == set(FIELDS)


def test_configuration_defaults():
    policy = AccessControlPolicy()

    assert all(
        getattr(policy, field) is None
        for field in FIELDS
    )

    assert policy.evidence_references == {}


def test_baseline_defaults():
    baseline = AccessControlBaseline()

    assert all(
        getattr(baseline, field) is True
        for field in FIELDS
    )


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False, None])
def test_valid_configuration_values(field, value):
    policy = AccessControlPolicy.model_validate({
        field: value
    })

    assert getattr(policy, field) is value


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize(
    "value",
    [1, 0, "true", "false", [], {}],
)
def test_invalid_configuration_values(field, value):
    with pytest.raises(ValidationError):
        AccessControlPolicy.model_validate({
            field: value
        })


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_valid_baseline_values(field, value):
    baseline = AccessControlBaseline.model_validate({
        field: value
    })

    assert getattr(baseline, field) is value


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize(
    "value",
    [1, 0, "true", "false", None, [], {}],
)
def test_invalid_baseline_values(field, value):
    with pytest.raises(ValidationError):
        AccessControlBaseline.model_validate({
            field: value
        })


@pytest.mark.parametrize("field", FIELDS)
def test_baseline_immutability(field):
    baseline = AccessControlBaseline()

    with pytest.raises(ValidationError):
        setattr(baseline, field, False)


def test_unknown_configuration_field():
    with pytest.raises(ValidationError):
        AccessControlPolicy.model_validate({
            "unknown_field": True
        })


def test_unknown_baseline_field():
    with pytest.raises(ValidationError):
        AccessControlBaseline.model_validate({
            "unknown_field": True
        })


@pytest.mark.parametrize(
    "references",
    [
        None,
        [],
        "invalid",
        {"permission_baseline_documented": 123},
        {"permission_baseline_documented": True},
        {123: "LAB-EVIDENCE"},
    ],
)
def test_invalid_evidence_references(references):
    with pytest.raises(ValidationError):
        AccessControlPolicy.model_validate({
            "evidence_references": references
        })


def test_evidence_reference_isolation():
    first = AccessControlPolicy()
    second = AccessControlPolicy()

    first.evidence_references[
        "permission_baseline_documented"
    ] = "LAB-ACL-001"

    assert second.evidence_references == {}


def test_configuration_serialization():
    policy = AccessControlPolicy(
        permission_baseline_documented=True,
        evidence_references={
            "permission_baseline_documented": "LAB-ACL-001"
        },
    )

    restored = AccessControlPolicy.model_validate_json(
        policy.model_dump_json()
    )

    assert restored == policy


def test_baseline_serialization():
    baseline = AccessControlBaseline(
        permission_baseline_documented=False
    )

    restored = AccessControlBaseline.model_validate_json(
        baseline.model_dump_json()
    )

    assert restored == baseline


def test_domain_configuration_integration():
    configuration = DomainConfiguration(
        domain="lab.example.com",
        access_control=AccessControlPolicy(
            permission_baseline_documented=True,
            evidence_references={
                "permission_baseline_documented": "LAB-ACL-001"
            },
        ),
    )

    assert configuration.assessment_data()["access_control"] == {
        "permission_baseline_documented": True,
        "evidence_references": {
            "permission_baseline_documented": "LAB-ACL-001"
        },
    }


def test_optional_acl_configuration():
    configuration = DomainConfiguration(
        domain="lab.example.com"
    )

    assert configuration.access_control is None
    assert "access_control" not in configuration.assessment_data()


@pytest.mark.parametrize("value", [True, 123, [], "invalid"])
def test_invalid_acl_policy_container(value):
    with pytest.raises(ValidationError):
        DomainConfiguration.model_validate({
            "domain": "lab.example.com",
            "access_control": value,
        })


def test_security_baseline_integration():
    baseline = SecurityBaseline()

    assert isinstance(
        baseline.access_control,
        AccessControlBaseline,
    )


def test_custom_security_baseline():
    baseline = SecurityBaseline(
        access_control=AccessControlBaseline(
            permission_baseline_documented=False
        )
    )

    assert (
        baseline.access_control.permission_baseline_documented
        is False
    )


def test_default_json_baseline_synchronized():
    path = (
        Path(__file__).resolve().parents[1]
        / "baselines"
        / "default.json"
    )

    baseline = SecurityBaseline.model_validate_json(
        path.read_text(encoding="utf-8")
    )

    assert baseline == SecurityBaseline()


def test_acl_evidence_inventory():
    inventory = get_configuration_inventory()

    acl_fields = {
        field
        for field in inventory
        if field.startswith("access_control.")
    }

    assert acl_fields == {
        f"access_control.{field}"
        for field in FIELDS
    }

    assert len(inventory) == 149


def test_synthetic_acl_fixture():
    configuration = DomainConfiguration.model_validate_json(
        (FIXTURES / "access_control_configuration.json")
        .read_text(encoding="utf-8")
    )

    assert configuration.access_control is not None

    for index, field in enumerate(FIELDS, 1):
        assert getattr(configuration.access_control, field) is True

        assert configuration.access_control.evidence_references[
            field
        ] == f"LAB-ACL-EVIDENCE-{index:03d}"


def test_legacy_gpo_fixture():
    configuration = DomainConfiguration.model_validate_json(
        (FIXTURES / "advanced_group_policy_configuration.json")
        .read_text(encoding="utf-8")
    )

    assert configuration.access_control is None
    assert "access_control" not in configuration.assessment_data()


def test_previous_fixture_sections_preserved():
    previous = json.loads(
        (FIXTURES / "advanced_group_policy_configuration.json")
        .read_text(encoding="utf-8")
    )

    current = json.loads(
        (FIXTURES / "access_control_configuration.json")
        .read_text(encoding="utf-8")
    )

    assert set(current) - set(previous) == {"access_control"}

    for section, value in previous.items():
        assert current[section] == value
