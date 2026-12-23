from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import ServiceAccountBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.service_accounts import ServiceAccountAudit

FIELDS = [
    "service_account_ownership_documented",
    "managed_service_accounts_adopted",
    "credential_rotation_verified",
    "service_account_least_privilege_reviewed",
    "service_account_lifecycle_reviewed",
]

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "service_account_configuration.json"
)


def configuration(value):
    return {
        "service_accounts": {
            **dict.fromkeys(FIELDS, value),
            "evidence_references": {
                field: f"LAB-SVC-{index:03d}"
                for index, field in enumerate(FIELDS, start=1)
            },
        }
    }


def test_compliant_service_accounts():
    findings = ServiceAccountAudit().assess(
        configuration(True)
    )

    assert len(findings) == 5
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_service_accounts():
    findings = ServiceAccountAudit().assess(
        configuration(False)
    )

    assert len(findings) == 5
    assert all(f.status == Status.FAIL for f in findings)
    assert all(f.remediation for f in findings)
    assert all(f.impact for f in findings)


def test_missing_service_accounts():
    findings = ServiceAccountAudit().assess({})

    assert len(findings) == 5
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


def test_partial_service_account_evidence():
    data = configuration(True)

    del data["service_accounts"]["evidence_references"][
        "credential_rotation_verified"
    ]

    findings = ServiceAccountAudit().assess(data)

    assert findings[2].status == Status.NOT_ASSESSED
    assert sum(f.status == Status.PASS for f in findings) == 4


def test_disabled_service_account_requirement():
    baseline = ServiceAccountBaseline(
        managed_service_accounts_adopted=False
    )

    findings = ServiceAccountAudit(baseline).assess(
        configuration(False)
    )

    assert findings[1].status == Status.NOT_APPLICABLE
    assert findings[1].expected_value is None


def test_evidence_traceability():
    findings = ServiceAccountAudit().assess(
        configuration(True)
    )

    assert all(
        f.assessment_method == "manual_attestation"
        for f in findings
    )

    assert all(f.evidence_reference for f in findings)


def test_unique_control_ids():
    findings = ServiceAccountAudit().assess({})

    assert len({f.finding_id for f in findings}) == 5


def test_severity_classification():
    findings = ServiceAccountAudit().assess({})

    assert sum(
        f.severity == Severity.HIGH for f in findings
    ) == 3

    assert sum(
        f.severity == Severity.MEDIUM for f in findings
    ) == 2


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_service_account_value(value):
    data = configuration(True)

    data["service_accounts"][
        "credential_rotation_verified"
    ] = value

    findings = ServiceAccountAudit().assess(data)

    assert findings[2].status == Status.ERROR


@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_missing_evidence_reference(evidence):
    data = configuration(True)

    data["service_accounts"]["evidence_references"][
        "credential_rotation_verified"
    ] = evidence

    findings = ServiceAccountAudit().assess(data)

    assert findings[2].status == Status.NOT_ASSESSED


def test_invalid_evidence_reference():
    data = configuration(True)

    data["service_accounts"]["evidence_references"][
        "credential_rotation_verified"
    ] = 123

    findings = ServiceAccountAudit().assess(data)

    assert findings[2].status == Status.ERROR


def test_service_account_configuration_import():
    config = load_configuration(FIXTURE)

    findings = ServiceAccountAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 5
    assert all(f.status == Status.PASS for f in findings)
