import pytest

from adsentinel.core.models import Status
from adsentinel.modules.account_governance import AccountGovernanceAudit

FIELDS = [
    "ownership_documented",
    "access_reviews_performed",
    "inactive_accounts_reviewed",
    "deprovisioning_verified",
    "expiration_policy_documented",
    "password_exceptions_reviewed",
    "shared_accounts_governed",
    "provisioning_approved",
]


def test_compliant_governance():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            **dict.fromkeys(FIELDS, True),
            "evidence_references": dict.fromkeys(FIELDS, "LAB-EVIDENCE"),
        }
    })

    assert len(findings) == 8
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_governance():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            **dict.fromkeys(FIELDS, False),
            "evidence_references": dict.fromkeys(FIELDS, "LAB-EVIDENCE"),
        }
    })

    assert len(findings) == 8
    assert all(f.status == Status.FAIL for f in findings)


def test_missing_governance():
    findings = AccountGovernanceAudit().assess({})

    assert len(findings) == 8
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


def test_partial_governance():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": True,
            "deprovisioning_verified": False,
            "evidence_references": {
                "ownership_documented": "LAB-001",
                "deprovisioning_verified": "LAB-004",
            },
        }
    })

    assert findings[0].status == Status.PASS
    assert findings[3].status == Status.FAIL

    assert sum(
        f.status == Status.NOT_ASSESSED for f in findings
    ) == 6


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_governance_value(value):
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": value,
        }
    })

    assert findings[0].status == Status.ERROR


def test_unique_control_ids():
    findings = AccountGovernanceAudit().assess({})

    identifiers = {f.finding_id for f in findings}

    assert len(identifiers) == 8


@pytest.mark.parametrize("value", [True, False])
def test_missing_evidence_reference(value):
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": value,
        }
    })

    assert findings[0].status == Status.NOT_ASSESSED


def test_blank_evidence_reference():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": True,
            "evidence_references": {
                "ownership_documented": "   ",
            },
        }
    })

    assert findings[0].status == Status.NOT_ASSESSED


def test_evidence_traceability():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": True,
            "evidence_references": {
                "ownership_documented": "LAB-EVIDENCE-001",
            },
        }
    })

    assert findings[0].status == Status.PASS
    assert findings[0].assessment_method == "manual_attestation"
    assert findings[0].evidence_reference == "LAB-EVIDENCE-001"


def test_invalid_evidence_reference():
    findings = AccountGovernanceAudit().assess({
        "account_governance": {
            "ownership_documented": True,
            "evidence_references": {
                "ownership_documented": 123,
            },
        }
    })

    assert findings[0].status == Status.ERROR
