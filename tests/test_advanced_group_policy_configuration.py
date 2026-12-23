"""Regression tests for Group Policy configuration and baselines."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.core.baseline import (
    GroupPolicyBaseline,
    SecurityBaseline,
)
from adsentinel.core.configuration import (
    DomainConfiguration,
    GroupPolicyGovernance,
)

FIXTURES = Path(__file__).parent / "fixtures"

ADDITIONAL_FIELDS = (
    "gpo_ownership_documented",
    "gpo_delegation_governed",
    "gpo_content_integrity_verified",
    "gpo_link_authorization_reviewed",
    "gpo_change_monitoring_verified",
    "gpo_security_filtering_reviewed",
    "gpo_exceptions_governed",
    "gpo_deployment_validated",
    "gpo_configuration_consistency_verified",
    "gpo_recovery_tested",
)


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
@pytest.mark.parametrize("value", [True, False, None])
def test_configuration_valid_values(field, value):
    configuration = GroupPolicyGovernance(
        **{field: value}
    )

    assert getattr(configuration, field) is value


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
@pytest.mark.parametrize(
    "value",
    ["true", "false", 1, 0, [], {}],
)
def test_configuration_rejects_invalid_values(field, value):
    with pytest.raises(ValidationError):
        GroupPolicyGovernance(**{field: value})


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
def test_configuration_defaults(field):
    configuration = GroupPolicyGovernance()

    assert getattr(configuration, field) is None


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_baseline_valid_values(field, value):
    baseline = GroupPolicyBaseline(
        **{field: value}
    )

    assert getattr(baseline, field) is value


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
@pytest.mark.parametrize(
    "value",
    ["true", "false", 1, 0, [], {}, None],
)
def test_baseline_rejects_invalid_values(field, value):
    with pytest.raises(ValidationError):
        GroupPolicyBaseline(**{field: value})


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
def test_baseline_defaults(field):
    baseline = GroupPolicyBaseline()

    assert getattr(baseline, field) is True


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
def test_baseline_is_immutable(field):
    baseline = GroupPolicyBaseline()

    with pytest.raises(ValidationError):
        setattr(baseline, field, False)


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
def test_evidence_reference_preservation(field):
    reference = f"LAB-EVIDENCE-{field}"

    configuration = DomainConfiguration(
        domain="lab.example.com",
        group_policy=GroupPolicyGovernance(
            **{field: True},
            evidence_references={
                field: reference,
            },
        ),
    )

    data = configuration.assessment_data()

    assert data["group_policy"][field] is True

    assert (
        data["group_policy"]["evidence_references"][field]
        == reference
    )


@pytest.mark.parametrize("field", ADDITIONAL_FIELDS)
def test_missing_evidence_not_serialized(field):
    configuration = DomainConfiguration(
        domain="lab.example.com",
        group_policy=GroupPolicyGovernance(),
    )

    data = configuration.assessment_data()

    assert field not in data["group_policy"]


def test_configuration_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        GroupPolicyGovernance(unknown_requirement=True)


def test_baseline_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        GroupPolicyBaseline(unknown_requirement=True)


def test_schema_and_baseline_alignment():
    configuration_fields = (
        set(GroupPolicyGovernance.model_fields)
        - {"evidence_references"}
    )

    baseline_fields = set(
        GroupPolicyBaseline.model_fields
    )

    assert configuration_fields == baseline_fields
    assert len(configuration_fields) == 15


def test_default_baseline_file_consistency():
    path = (
        Path(__file__).resolve().parents[1]
        / "baselines"
        / "default.json"
    )

    baseline = SecurityBaseline.model_validate_json(
        path.read_text(encoding="utf-8")
    )

    assert baseline == SecurityBaseline()


def test_legacy_fixture_compatibility():
    path = FIXTURES / "certificate_services_configuration.json"

    configuration = DomainConfiguration.model_validate_json(
        path.read_text(encoding="utf-8")
    )

    assert configuration.group_policy is not None

    for field in ADDITIONAL_FIELDS:
        assert getattr(configuration.group_policy, field) is None

        assert (
            field
            not in configuration.group_policy.evidence_references
        )

    assert len(
        configuration.group_policy.evidence_references
    ) == 5


def test_advanced_fixture_configuration():
    path = (
        FIXTURES
        / "advanced_group_policy_configuration.json"
    )

    configuration = DomainConfiguration.model_validate_json(
        path.read_text(encoding="utf-8")
    )

    assert configuration.group_policy is not None

    policy = configuration.group_policy

    for index, field in enumerate(
        ADDITIONAL_FIELDS,
        start=6,
    ):
        assert getattr(policy, field) is True

        assert policy.evidence_references[field] == (
            f"LAB-GPO-EVIDENCE-{index:03d}"
        )

    assert len(policy.evidence_references) == 15


def test_fixture_preserves_existing_sections():
    legacy = json.loads(
        (
            FIXTURES
            / "certificate_services_configuration.json"
        ).read_text(encoding="utf-8")
    )

    advanced = json.loads(
        (
            FIXTURES
            / "advanced_group_policy_configuration.json"
        ).read_text(encoding="utf-8")
    )

    assert set(legacy) == set(advanced)

    for section in legacy:
        if section != "group_policy":
            assert legacy[section] == advanced[section]

    for field, value in legacy["group_policy"].items():
        if field != "evidence_references":
            assert advanced["group_policy"][field] == value

    for field, reference in (
        legacy["group_policy"]["evidence_references"].items()
    ):
        assert (
            advanced["group_policy"]["evidence_references"][field]
            == reference
        )
