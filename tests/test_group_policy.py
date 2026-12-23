from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import GroupPolicyBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.group_policy import GroupPolicyAudit

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "group_policy_configuration.json"
)

FIELDS = [
    "gpo_changes_authorized",
    "gpo_permissions_reviewed",
    "gpo_security_baseline_verified",
    "gpo_backups_verified",
    "gpo_lifecycle_reviewed",
]


def configuration(value=True):
    return {
        "group_policy": {
            **dict.fromkeys(FIELDS, value),
            "evidence_references": {
                field: f"LAB-GPO-EVIDENCE-{index:03d}"
                for index, field in enumerate(FIELDS, start=1)
            },
        }
    }


def test_compliant_group_policy():
    findings = GroupPolicyAudit().assess(
        configuration()
    )

    assert len(findings) == 15
    assert all(
        f.status == Status.PASS for f in findings[:5]
    )
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings[5:]
    )


def test_noncompliant_group_policy():
    findings = GroupPolicyAudit().assess(
        configuration(False)
    )

    assert len(findings) == 15
    assert all(
        f.status == Status.FAIL for f in findings[:5]
    )
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings[5:]
    )
    assert all(f.remediation for f in findings[:5])
    assert all(f.impact for f in findings[:5])
    assert all(not f.remediation for f in findings[5:])
    assert all(not f.impact for f in findings[5:])


def test_missing_group_policy():
    findings = GroupPolicyAudit().assess({})

    assert len(findings) == 15
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


@pytest.mark.parametrize("field", FIELDS)
def test_partial_group_policy_configuration(field):
    data = configuration()

    del data["group_policy"][field]

    findings = GroupPolicyAudit().assess(data)

    assert sum(
        f.status == Status.NOT_ASSESSED for f in findings
    ) == 11

    assert sum(
        f.status == Status.PASS for f in findings
    ) == 4


@pytest.mark.parametrize("field", FIELDS)
def test_missing_evidence_reference(field):
    data = configuration()

    del data["group_policy"]["evidence_references"][field]

    findings = GroupPolicyAudit().assess(data)

    assert sum(
        f.status == Status.NOT_ASSESSED for f in findings
    ) == 11


def test_unique_control_ids():
    findings = GroupPolicyAudit().assess({})

    assert len({f.finding_id for f in findings}) == 15


def test_severity_classification():
    findings = GroupPolicyAudit().assess({})

    assert sum(
        f.severity == Severity.HIGH for f in findings
    ) == 10

    assert sum(
        f.severity == Severity.MEDIUM for f in findings
    ) == 5


def test_assessment_method():
    findings = GroupPolicyAudit().assess(
        configuration()
    )

    assert all(
        f.assessment_method == "manual_attestation"
        for f in findings
    )


def test_evidence_traceability():
    findings = GroupPolicyAudit().assess(
        configuration()
    )

    for index, finding in enumerate(findings[:5], start=1):
        assert finding.evidence_reference == (
            f"LAB-GPO-EVIDENCE-{index:03d}"
        )

    assert all(
        f.evidence_reference is None for f in findings[5:]
    )
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings[5:]
    )


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_governance_value(value):
    data = configuration()

    data["group_policy"]["gpo_permissions_reviewed"] = value

    findings = GroupPolicyAudit().assess(data)

    assert findings[1].status == Status.ERROR


@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_invalid_or_missing_evidence(evidence):
    data = configuration()

    data["group_policy"]["evidence_references"][
        "gpo_changes_authorized"
    ] = evidence

    findings = GroupPolicyAudit().assess(data)

    assert findings[0].status == Status.NOT_ASSESSED


def test_invalid_evidence_type():
    data = configuration()

    data["group_policy"]["evidence_references"][
        "gpo_changes_authorized"
    ] = 123

    findings = GroupPolicyAudit().assess(data)

    assert findings[0].status == Status.ERROR


def test_disabled_group_policy_requirement():
    baseline = GroupPolicyBaseline(
        gpo_backups_verified=False
    )

    findings = GroupPolicyAudit(baseline).assess(
        configuration()
    )

    assert findings[3].status == Status.NOT_APPLICABLE
    assert findings[3].expected_value is None


def test_failed_control_without_evidence():
    data = configuration(False)

    data["group_policy"]["evidence_references"] = {}

    findings = GroupPolicyAudit().assess(data)

    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


def test_group_policy_configuration_import():
    config = load_configuration(FIXTURE)

    findings = GroupPolicyAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 15
    assert all(
        f.status == Status.PASS for f in findings[:5]
    )
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings[5:]
    )
