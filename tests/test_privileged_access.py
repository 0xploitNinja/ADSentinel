import pytest

from adsentinel.core.baseline import PrivilegedAccessBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Status
from adsentinel.modules.privileged_access import PrivilegedAccessAudit

FIELDS = [
    "privileged_access_authorized",
    "privileged_access_reviewed",
    "administrative_accounts_separated",
    "least_privilege_reviewed",
    "emergency_access_governed",
    "privileged_sessions_monitored",
    "privileged_access_revoked",
]


def configuration(value):
    return {
        "privileged_access": {
            **dict.fromkeys(FIELDS, value),
            "evidence_references": {
                field: f"LAB-PRV-{index:03d}"
                for index, field in enumerate(FIELDS, start=1)
            },
        }
    }


def test_compliant_privileged_access():
    findings = PrivilegedAccessAudit().assess(
        configuration(True)
    )

    assert len(findings) == 7
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_privileged_access():
    findings = PrivilegedAccessAudit().assess(
        configuration(False)
    )

    assert len(findings) == 7
    assert all(f.status == Status.FAIL for f in findings)
    assert all(f.remediation for f in findings)


def test_missing_privileged_access():
    findings = PrivilegedAccessAudit().assess({})

    assert len(findings) == 7
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


def test_disabled_requirement():
    baseline = PrivilegedAccessBaseline(
        emergency_access_governed=False
    )

    findings = PrivilegedAccessAudit(baseline).assess(
        configuration(False)
    )

    assert findings[4].status == Status.NOT_APPLICABLE
    assert findings[4].expected_value is None


def test_evidence_traceability():
    findings = PrivilegedAccessAudit().assess(
        configuration(True)
    )

    assert all(
        f.assessment_method == "manual_attestation"
        for f in findings
    )

    assert all(f.evidence_reference for f in findings)


def test_unique_control_ids():
    findings = PrivilegedAccessAudit().assess({})

    assert len({f.finding_id for f in findings}) == 7


@pytest.mark.parametrize(
    "observed,evidence,required,expected",
    [
        (True, "LAB-001", True, Status.PASS),
        (False, "LAB-001", True, Status.FAIL),
        (True, None, True, Status.NOT_ASSESSED),
        (False, None, True, Status.NOT_ASSESSED),
        (True, "   ", True, Status.NOT_ASSESSED),
        (None, "LAB-001", True, Status.NOT_ASSESSED),
        ("true", "LAB-001", True, Status.ERROR),
        (True, 123, True, Status.ERROR),
        (False, None, False, Status.NOT_APPLICABLE),
    ],
)
def test_attestation_evaluation(
    observed, evidence, required, expected
):
    assert evaluate_attestation(
        observed, evidence, required
    ) == expected
