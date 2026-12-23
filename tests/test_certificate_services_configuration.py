from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.baseline_import import load_baseline
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    CertificateServicesBaseline,
    SecurityBaseline,
)
from adsentinel.core.configuration import (
    CertificateServicesPolicy,
    DomainConfiguration,
)

FIELDS = (
    "ca_inventory_documented",
    "certificate_templates_reviewed",
    "enrollment_authorization_reviewed",
    "certificate_issuance_policy_reviewed",
    "ca_administrative_access_reviewed",
    "certificate_authentication_policy_reviewed",
    "certificate_mapping_policy_reviewed",
    "enrollment_transport_security_verified",
    "ca_private_key_protection_verified",
    "cryptographic_baseline_verified",
    "certificate_validity_policy_reviewed",
    "certificate_revocation_verified",
    "ca_audit_logging_verified",
    "ca_backup_recovery_verified",
    "certificate_lifecycle_reviewed",
)

FIXTURES = Path(__file__).parent / "fixtures"

ROOT = Path(__file__).resolve().parents[1]


def test_configuration_field_inventory():
    assert set(CertificateServicesPolicy.model_fields) == (
        set(FIELDS) | {"evidence_references"}
    )


def test_baseline_field_inventory():
    assert set(CertificateServicesBaseline.model_fields) == (
        set(FIELDS)
    )


def test_configuration_defaults():
    policy = CertificateServicesPolicy()

    assert all(
        getattr(policy, field) is None
        for field in FIELDS
    )

    assert policy.evidence_references == {}


def test_baseline_defaults():
    baseline = CertificateServicesBaseline()

    assert all(
        getattr(baseline, field) is True
        for field in FIELDS
    )


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False, None])
def test_valid_configuration_values(field, value):
    policy = CertificateServicesPolicy(
        **{field: value}
    )

    assert getattr(policy, field) is value


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", ["true", 1, [], {}])
def test_invalid_configuration_values(field, value):
    with pytest.raises(ValidationError):
        CertificateServicesPolicy(
            **{field: value}
        )


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_valid_baseline_values(field, value):
    baseline = CertificateServicesBaseline(
        **{field: value}
    )

    assert getattr(baseline, field) is value


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", ["true", 1, None])
def test_invalid_baseline_values(field, value):
    with pytest.raises(ValidationError):
        CertificateServicesBaseline(
            **{field: value}
        )


def test_unknown_configuration_field_rejected():
    with pytest.raises(ValidationError):
        CertificateServicesPolicy(
            unknown_field=True
        )


def test_unknown_baseline_field_rejected():
    with pytest.raises(ValidationError):
        CertificateServicesBaseline(
            unknown_field=True
        )


@pytest.mark.parametrize("value", [123, True, [], None])
def test_invalid_evidence_reference_value(value):
    with pytest.raises(ValidationError):
        CertificateServicesPolicy(
            evidence_references={
                FIELDS[0]: value
            }
        )


@pytest.mark.parametrize("value", [[], "reference", None])
def test_invalid_evidence_reference_container(value):
    with pytest.raises(ValidationError):
        CertificateServicesPolicy(
            evidence_references=value
        )


def test_evidence_reference_defaults_are_independent():
    first = CertificateServicesPolicy()
    second = CertificateServicesPolicy()

    first.evidence_references[FIELDS[0]] = "LAB-CS-001"

    assert second.evidence_references == {}


def test_baseline_is_frozen():
    baseline = CertificateServicesBaseline()

    with pytest.raises(ValidationError):
        baseline.ca_inventory_documented = False


def test_configuration_json_roundtrip():
    policy = CertificateServicesPolicy(
        ca_inventory_documented=True,
        evidence_references={
            FIELDS[0]: "LAB-CS-001"
        },
    )

    restored = CertificateServicesPolicy.model_validate_json(
        policy.model_dump_json()
    )

    assert restored == policy


def test_baseline_json_roundtrip():
    baseline = CertificateServicesBaseline(
        ca_inventory_documented=False
    )

    restored = CertificateServicesBaseline.model_validate_json(
        baseline.model_dump_json()
    )

    assert restored == baseline


def test_legacy_configuration_compatibility():
    config = load_configuration(
        FIXTURES / "audit_logging_configuration.json"
    )

    assert config.certificate_services is None

    assert "certificate_services" not in (
        config.assessment_data()
    )


def test_legacy_baseline_compatibility():
    baseline = SecurityBaseline.model_validate({})

    assert baseline.certificate_services == (
        CertificateServicesBaseline()
    )


def test_domain_configuration_preserves_evidence():
    config = DomainConfiguration(
        domain="lab.example.com",
        certificate_services=CertificateServicesPolicy(
            ca_inventory_documented=True,
            evidence_references={
                FIELDS[0]: "LAB-CS-001"
            },
        ),
    )

    data = config.assessment_data()

    assert data["certificate_services"][FIELDS[0]] is True

    assert data["certificate_services"][
        "evidence_references"
    ][FIELDS[0]] == "LAB-CS-001"


def test_missing_attestations_excluded_from_assessment_data():
    config = DomainConfiguration(
        domain="lab.example.com",
        certificate_services=CertificateServicesPolicy(),
    )

    data = config.assessment_data()

    assert data["certificate_services"] == {
        "evidence_references": {}
    }


def test_default_baseline_file_consistency():
    baseline = load_baseline(
        ROOT / "baselines" / "default.json"
    )

    assert baseline == SecurityBaseline()


def test_synthetic_fixture_configuration():
    config = load_configuration(
        FIXTURES / "certificate_services_configuration.json"
    )

    policy = config.certificate_services

    assert policy is not None

    assert all(
        getattr(policy, field) is True
        for field in FIELDS
    )

    assert set(policy.evidence_references) == set(FIELDS)


def test_custom_baseline_propagation():
    baseline = SecurityBaseline(
        certificate_services=CertificateServicesBaseline(
            ca_inventory_documented=False
        )
    )

    assert baseline.certificate_services.ca_inventory_documented is False

    assert all(
        getattr(baseline.certificate_services, field) is True
        for field in FIELDS[1:]
    )
