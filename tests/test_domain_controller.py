from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import DomainControllerBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.domain_controller import DomainControllerAudit

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "domain_controller_configuration.json"
)

FIELDS = [
    "security_patch_compliant",
    "endpoint_protection_enforced",
    "host_firewall_enforced",
    "administrative_access_restricted",
    "backup_recovery_verified",
]


def configuration(value=True):
    return {
        "domain_controller": {
            **dict.fromkeys(FIELDS, value),
            "evidence_references": {
                "backup_recovery_verified": "LAB-DC-BACKUP-001"
            },
        }
    }


def test_compliant_domain_controller():
    findings = DomainControllerAudit().assess(
        configuration()
    )

    assert len(findings) == 5
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_domain_controller():
    findings = DomainControllerAudit().assess(
        configuration(False)
    )

    assert len(findings) == 5
    assert all(f.status == Status.FAIL for f in findings)
    assert all(f.remediation for f in findings)
    assert all(f.impact for f in findings)


def test_missing_domain_controller():
    findings = DomainControllerAudit().assess({})

    assert len(findings) == 5
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


@pytest.mark.parametrize("field", FIELDS)
def test_partial_domain_controller_configuration(field):
    data = configuration()

    del data["domain_controller"][field]

    findings = DomainControllerAudit().assess(data)

    assert sum(
        f.status == Status.NOT_ASSESSED for f in findings
    ) == 1

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 4


def test_unique_control_ids():
    findings = DomainControllerAudit().assess({})

    assert len({f.finding_id for f in findings}) == 5


def test_severity_classification():
    findings = DomainControllerAudit().assess({})

    assert all(
        f.severity == Severity.HIGH for f in findings
    )


def test_assessment_method_distribution():
    findings = DomainControllerAudit().assess(
        configuration()
    )

    assert sum(
        f.assessment_method == "configuration_review"
        for f in findings
    ) == 4

    assert sum(
        f.assessment_method == "manual_attestation"
        for f in findings
    ) == 1


def test_backup_evidence_traceability():
    findings = DomainControllerAudit().assess(
        configuration()
    )

    assert findings[4].evidence_reference == "LAB-DC-BACKUP-001"


@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_missing_backup_evidence(evidence):
    data = configuration()

    data["domain_controller"]["evidence_references"][
        "backup_recovery_verified"
    ] = evidence

    findings = DomainControllerAudit().assess(data)

    assert findings[4].status == Status.NOT_ASSESSED


def test_invalid_backup_evidence():
    data = configuration()

    data["domain_controller"]["evidence_references"][
        "backup_recovery_verified"
    ] = 123

    findings = DomainControllerAudit().assess(data)

    assert findings[4].status == Status.ERROR


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_configuration_value(value):
    data = configuration()

    data["domain_controller"][
        "host_firewall_enforced"
    ] = value

    findings = DomainControllerAudit().assess(data)

    assert findings[2].status == Status.ERROR


def test_disabled_backup_requirement():
    baseline = DomainControllerBaseline(
        backup_recovery_verified=False
    )

    findings = DomainControllerAudit(baseline).assess(
        configuration()
    )

    assert findings[4].status == Status.NOT_APPLICABLE
    assert findings[4].expected_value is None


def test_domain_controller_configuration_import():
    config = load_configuration(FIXTURE)

    findings = DomainControllerAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 5
    assert all(f.status == Status.PASS for f in findings)
