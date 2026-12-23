from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import AuditLoggingBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.audit_logging import AuditLoggingAudit

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "audit_logging_configuration.json"
)

FIELDS = [
    "advanced_audit_policy_enforced",
    "centralized_log_collection_enabled",
    "security_log_retention_days",
    "security_monitoring_reviewed",
]


def configuration():
    return {
        "audit_logging": {
            "advanced_audit_policy_enforced": True,
            "centralized_log_collection_enabled": True,
            "security_log_retention_days": 90,
            "security_monitoring_reviewed": True,
            "evidence_references": {
                field: f"LAB-LOG-EVIDENCE-{index:03d}"
                for index, field in enumerate(FIELDS, start=1)
            },
        }
    }


def test_compliant_audit_logging():
    findings = AuditLoggingAudit().assess(configuration())

    assert len(findings) == 4
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_audit_logging():
    data = configuration()

    data["audit_logging"].update({
        "advanced_audit_policy_enforced": False,
        "centralized_log_collection_enabled": False,
        "security_log_retention_days": 30,
        "security_monitoring_reviewed": False,
    })

    findings = AuditLoggingAudit().assess(data)

    assert len(findings) == 4
    assert all(f.status == Status.FAIL for f in findings)
    assert all(f.remediation for f in findings)
    assert all(f.impact for f in findings)


def test_missing_audit_logging():
    findings = AuditLoggingAudit().assess({})

    assert len(findings) == 4
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


@pytest.mark.parametrize("field", FIELDS)
def test_partial_audit_logging_configuration(field):
    data = configuration()

    del data["audit_logging"][field]

    findings = AuditLoggingAudit().assess(data)

    assert sum(
        f.status == Status.NOT_ASSESSED for f in findings
    ) == 1

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 3


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (0, Status.FAIL),
        (30, Status.FAIL),
        (89, Status.FAIL),
        (90, Status.PASS),
        (91, Status.PASS),
        (365, Status.PASS),
    ],
)
def test_retention_threshold(days, expected):
    data = configuration()

    data["audit_logging"]["security_log_retention_days"] = days

    findings = AuditLoggingAudit().assess(data)

    assert findings[2].status == expected


@pytest.mark.parametrize("value", ["90", True, -1, 90.5, []])
def test_invalid_retention_value(value):
    data = configuration()

    data["audit_logging"]["security_log_retention_days"] = value

    findings = AuditLoggingAudit().assess(data)

    assert findings[2].status == Status.ERROR


def test_custom_retention_baseline():
    baseline = AuditLoggingBaseline(
        minimum_security_log_retention_days=365
    )

    findings = AuditLoggingAudit(baseline).assess(
        configuration()
    )

    assert findings[2].status == Status.FAIL
    assert findings[2].expected_value == "At least 365 days"


def test_unique_control_ids():
    findings = AuditLoggingAudit().assess({})

    assert len({f.finding_id for f in findings}) == 4


def test_severity_classification():
    findings = AuditLoggingAudit().assess({})

    assert sum(
        f.severity == Severity.HIGH for f in findings
    ) == 3

    assert sum(
        f.severity == Severity.MEDIUM for f in findings
    ) == 1


def test_assessment_method_distribution():
    findings = AuditLoggingAudit().assess(configuration())

    assert sum(
        f.assessment_method == "configuration_review"
        for f in findings
    ) == 3

    assert sum(
        f.assessment_method == "manual_attestation"
        for f in findings
    ) == 1


def test_evidence_traceability():
    findings = AuditLoggingAudit().assess(configuration())

    for index, finding in enumerate(findings, start=1):
        assert finding.evidence_reference == (
            f"LAB-LOG-EVIDENCE-{index:03d}"
        )


@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_missing_monitoring_evidence(evidence):
    data = configuration()

    data["audit_logging"]["evidence_references"][
        "security_monitoring_reviewed"
    ] = evidence

    findings = AuditLoggingAudit().assess(data)

    assert findings[3].status == Status.NOT_ASSESSED


def test_invalid_monitoring_evidence():
    data = configuration()

    data["audit_logging"]["evidence_references"][
        "security_monitoring_reviewed"
    ] = 123

    findings = AuditLoggingAudit().assess(data)

    assert findings[3].status == Status.ERROR


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_audit_policy_value(value):
    data = configuration()

    data["audit_logging"][
        "advanced_audit_policy_enforced"
    ] = value

    findings = AuditLoggingAudit().assess(data)

    assert findings[0].status == Status.ERROR


def test_disabled_monitoring_requirement():
    baseline = AuditLoggingBaseline(
        security_monitoring_reviewed=False
    )

    findings = AuditLoggingAudit(baseline).assess(
        configuration()
    )

    assert findings[3].status == Status.NOT_APPLICABLE
    assert findings[3].expected_value is None


def test_audit_logging_configuration_import():
    config = load_configuration(FIXTURE)

    findings = AuditLoggingAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 4
    assert all(f.status == Status.PASS for f in findings)
