from copy import deepcopy
from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import CertificateServicesBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.certificate_services import CertificateServicesAudit

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "certificate_services_configuration.json"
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


def configuration(value=True):
    return {
        "certificate_services": {
            **dict.fromkeys(FIELDS, value),
            "evidence_references": {
                field: f"LAB-CS-EVIDENCE-{index:03d}"
                for index, field in enumerate(FIELDS, start=1)
            },
        }
    }


def get_finding(findings, field):
    control_id = f"ADS-CS-{FIELDS.index(field) + 1:03d}"

    return next(
        finding
        for finding in findings
        if finding.finding_id == control_id
    )


def test_control_inventory():
    findings = CertificateServicesAudit().assess({})

    assert len(findings) == 15

    assert {f.finding_id for f in findings} == {
        f"ADS-CS-{index:03d}"
        for index in range(1, 16)
    }


def test_successful_attestations():
    findings = CertificateServicesAudit().assess(
        configuration()
    )

    assert len(findings) == 15
    assert all(f.status == Status.PASS for f in findings)


def test_failed_attestations():
    findings = CertificateServicesAudit().assess(
        configuration(False)
    )

    assert len(findings) == 15
    assert all(f.status == Status.FAIL for f in findings)
    assert all(f.remediation for f in findings)
    assert all(f.impact for f in findings)


def test_missing_certificate_services():
    findings = CertificateServicesAudit().assess({})

    assert len(findings) == 15
    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )


@pytest.mark.parametrize("field", FIELDS)
def test_missing_attestation(field):
    data = configuration()

    del data["certificate_services"][field]

    findings = CertificateServicesAudit().assess(data)

    assert get_finding(
        findings, field
    ).status == Status.NOT_ASSESSED

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 14


@pytest.mark.parametrize("field", FIELDS)
def test_missing_evidence_reference(field):
    data = configuration()

    del data["certificate_services"]["evidence_references"][field]

    findings = CertificateServicesAudit().assess(data)

    finding = get_finding(findings, field)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 14


@pytest.mark.parametrize("value", ["true", 1, [], {}])
def test_invalid_attestation(value):
    data = configuration()

    data["certificate_services"][FIELDS[0]] = value

    findings = CertificateServicesAudit().assess(data)

    assert findings[0].status == Status.ERROR


@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_blank_or_missing_evidence(evidence):
    data = configuration()

    data["certificate_services"]["evidence_references"][
        FIELDS[0]
    ] = evidence

    finding = CertificateServicesAudit().assess(data)[0]

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("evidence", [123, True, [], {}])
def test_invalid_evidence_type(evidence):
    data = configuration()

    data["certificate_services"]["evidence_references"][
        FIELDS[0]
    ] = evidence

    finding = CertificateServicesAudit().assess(data)[0]

    assert finding.status == Status.ERROR
    assert finding.evidence_reference is None


@pytest.mark.parametrize("field", FIELDS)
def test_individual_baseline_exclusion(field):
    baseline = CertificateServicesBaseline(
        **{field: False}
    )

    findings = CertificateServicesAudit(baseline).assess(
        configuration()
    )

    finding = get_finding(findings, field)

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.expected_value is None
    assert finding.observed_value is None
    assert finding.evidence_reference is None
    assert not finding.remediation
    assert not finding.impact

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 14


def test_complete_baseline_exclusion():
    baseline = CertificateServicesBaseline(
        **dict.fromkeys(FIELDS, False)
    )

    findings = CertificateServicesAudit(baseline).assess(
        configuration()
    )

    assert len(findings) == 15

    assert all(
        f.status == Status.NOT_APPLICABLE
        for f in findings
    )

    assert all(
        f.evidence_reference is None
        for f in findings
    )


def test_failed_attestations_without_evidence():
    data = configuration(False)

    data["certificate_services"]["evidence_references"] = {}

    findings = CertificateServicesAudit().assess(data)

    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )


def test_severity_distribution():
    findings = CertificateServicesAudit().assess({})

    assert sum(
        f.severity == Severity.HIGH for f in findings
    ) == 10

    assert sum(
        f.severity == Severity.MEDIUM for f in findings
    ) == 5


def test_assessment_method():
    findings = CertificateServicesAudit().assess(
        configuration()
    )

    assert all(
        f.assessment_method == "manual_attestation"
        for f in findings
    )


def test_evidence_traceability():
    findings = CertificateServicesAudit().assess(
        configuration()
    )

    for index, finding in enumerate(findings, start=1):
        assert finding.evidence_reference == (
            f"LAB-CS-EVIDENCE-{index:03d}"
        )


def test_finding_metadata():
    findings = CertificateServicesAudit().assess({})

    for finding in findings:
        assert finding.title
        assert finding.description
        assert finding.verification
        assert finding.category == "Certificate Services Security"
        assert finding.expected_value is True


def test_successful_attestation_has_no_failure_guidance():
    findings = CertificateServicesAudit().assess(
        configuration()
    )

    assert all(not f.impact for f in findings)
    assert all(not f.remediation for f in findings)


def test_configuration_not_modified():
    data = configuration()

    original = deepcopy(data)

    CertificateServicesAudit().assess(data)

    assert data == original


def test_certificate_services_configuration_import():
    config = load_configuration(FIXTURE)

    findings = CertificateServicesAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 15
    assert all(f.status == Status.PASS for f in findings)
