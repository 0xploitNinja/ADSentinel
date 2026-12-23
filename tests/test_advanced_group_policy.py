"""Regression tests for Group Policy governance assessments."""

from collections import Counter

import pytest

from adsentinel.core.baseline import GroupPolicyBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.group_policy import GroupPolicyAudit

CONTROL_FIELDS = (
    ("ADS-GPO-001", "gpo_changes_authorized"),
    ("ADS-GPO-002", "gpo_permissions_reviewed"),
    ("ADS-GPO-003", "gpo_security_baseline_verified"),
    ("ADS-GPO-004", "gpo_backups_verified"),
    ("ADS-GPO-005", "gpo_lifecycle_reviewed"),
    ("ADS-GPO-006", "gpo_ownership_documented"),
    ("ADS-GPO-007", "gpo_delegation_governed"),
    ("ADS-GPO-008", "gpo_content_integrity_verified"),
    ("ADS-GPO-009", "gpo_link_authorization_reviewed"),
    ("ADS-GPO-010", "gpo_change_monitoring_verified"),
    ("ADS-GPO-011", "gpo_security_filtering_reviewed"),
    ("ADS-GPO-012", "gpo_exceptions_governed"),
    ("ADS-GPO-013", "gpo_deployment_validated"),
    ("ADS-GPO-014", "gpo_configuration_consistency_verified"),
    ("ADS-GPO-015", "gpo_recovery_tested"),
)


def get_finding(module, control_id, configuration):
    """Return a specific finding from an assessment."""
    findings = module.assess(configuration)

    return next(
        finding
        for finding in findings
        if finding.finding_id == control_id
    )


def test_control_inventory():
    findings = GroupPolicyAudit().assess({})

    expected = {
        control_id for control_id, _ in CONTROL_FIELDS
    }

    assert len(findings) == 15
    assert {f.finding_id for f in findings} == expected


def test_baseline_field_inventory():
    expected = {
        field for _, field in CONTROL_FIELDS
    }

    assert set(GroupPolicyBaseline.model_fields) == expected


def test_severity_distribution():
    findings = GroupPolicyAudit().assess({})

    counts = Counter(f.severity for f in findings)

    assert counts[Severity.HIGH] == 10
    assert counts[Severity.MEDIUM] == 5


def test_assessment_methods():
    findings = GroupPolicyAudit().assess({})

    assert all(
        f.assessment_method == "manual_attestation"
        for f in findings
    )


@pytest.mark.parametrize("control_id,field", CONTROL_FIELDS)
@pytest.mark.parametrize(
    "observed,reference,expected_status",
    [
        (True, "LAB-EVIDENCE", Status.PASS),
        (False, "LAB-EVIDENCE", Status.FAIL),
        (None, "LAB-EVIDENCE", Status.NOT_ASSESSED),
        (True, None, Status.NOT_ASSESSED),
        (True, "", Status.NOT_ASSESSED),
        (True, "   ", Status.NOT_ASSESSED),
        ("true", "LAB-EVIDENCE", Status.ERROR),
        (True, 123, Status.ERROR),
    ],
)
def test_individual_control_assessment(
    control_id,
    field,
    observed,
    reference,
    expected_status,
):
    configuration = {
        "group_policy": {
            field: observed,
            "evidence_references": {
                field: reference,
            },
        },
    }

    finding = get_finding(
        GroupPolicyAudit(),
        control_id,
        configuration,
    )

    assert finding.status == expected_status
    assert finding.expected_value is True
    assert finding.verification

    if isinstance(reference, str) and reference.strip():
        assert finding.evidence_reference == reference
    else:
        assert finding.evidence_reference is None

    if expected_status == Status.FAIL:
        assert finding.impact
        assert finding.remediation
    else:
        assert not finding.impact
        assert not finding.remediation


@pytest.mark.parametrize("control_id,field", CONTROL_FIELDS)
@pytest.mark.parametrize("observed", [True, False])
def test_baseline_exclusion(control_id, field, observed):
    baseline = GroupPolicyBaseline(
        **{field: False}
    )

    configuration = {
        "group_policy": {
            field: observed,
            "evidence_references": {
                field: "LAB-EXCLUDED-EVIDENCE",
            },
        },
    }

    finding = get_finding(
        GroupPolicyAudit(baseline),
        control_id,
        configuration,
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None
    assert finding.expected_value is None
    assert finding.evidence_reference is None
    assert not finding.impact
    assert not finding.remediation


@pytest.mark.parametrize(
    "observed,expected_status",
    [
        (True, Status.PASS),
        (False, Status.FAIL),
    ],
)
def test_complete_evidence(observed, expected_status):
    configuration = {
        "group_policy": {
            **{
                field: observed
                for _, field in CONTROL_FIELDS
            },
            "evidence_references": {
                field: f"LAB-{control_id}"
                for control_id, field in CONTROL_FIELDS
            },
        },
    }

    findings = GroupPolicyAudit().assess(configuration)

    assert len(findings) == 15

    assert all(
        f.status == expected_status
        for f in findings
    )


def test_missing_evidence():
    findings = GroupPolicyAudit().assess({})

    assert len(findings) == 15

    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )
