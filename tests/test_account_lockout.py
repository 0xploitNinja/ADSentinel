import pytest

from adsentinel.core.baseline import AccountLockoutBaseline
from adsentinel.core.models import Status
from adsentinel.modules.account_lockout import AccountLockoutAudit


def test_compliant_lockout_policy():
    findings = AccountLockoutAudit().assess({
        "account_lockout_policy": {
            "lockout_threshold": 10,
            "lockout_duration_minutes": 15,
            "reset_counter_minutes": 15,
        }
    })

    assert len(findings) == 3
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_lockout_policy():
    findings = AccountLockoutAudit().assess({
        "account_lockout_policy": {
            "lockout_threshold": 0,
            "lockout_duration_minutes": 5,
            "reset_counter_minutes": 5,
        }
    })

    assert all(f.status == Status.FAIL for f in findings)


def test_missing_lockout_policy():
    findings = AccountLockoutAudit().assess({})

    assert len(findings) == 3
    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )


def test_administrative_unlock():
    findings = AccountLockoutAudit().assess({
        "account_lockout_policy": {
            "lockout_duration_minutes": 0,
        }
    })

    assert findings[1].status == Status.PASS


@pytest.mark.parametrize("value", ["10", True, -1])
def test_invalid_lockout_threshold(value):
    findings = AccountLockoutAudit().assess({
        "account_lockout_policy": {
            "lockout_threshold": value,
        }
    })

    assert findings[0].status == Status.ERROR


def test_custom_lockout_baseline():
    baseline = AccountLockoutBaseline(
        maximum_lockout_threshold=5
    )

    findings = AccountLockoutAudit(baseline).assess({
        "account_lockout_policy": {
            "lockout_threshold": 10,
        }
    })

    assert findings[0].status == Status.FAIL
