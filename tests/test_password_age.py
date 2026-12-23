import pytest

from adsentinel.core.baseline import PasswordAgeBaseline
from adsentinel.core.models import Status
from adsentinel.modules.password_age import PasswordAgeAudit


def test_password_age_policy():
    findings = PasswordAgeAudit().assess({
        "password_age_policy": {
            "minimum_password_age_days": 1,
            "maximum_password_age_days": 90,
        }
    })

    assert len(findings) == 3
    assert findings[0].status == Status.PASS
    assert findings[1].status == Status.NOT_APPLICABLE
    assert findings[2].status == Status.PASS


def test_missing_password_age_policy():
    findings = PasswordAgeAudit().assess({})

    assert findings[0].status == Status.NOT_ASSESSED
    assert findings[1].status == Status.NOT_APPLICABLE
    assert findings[2].status == Status.NOT_ASSESSED


def test_custom_expiration_baseline():
    baseline = PasswordAgeBaseline(
        maximum_password_age_days=90
    )

    findings = PasswordAgeAudit(baseline).assess({
        "password_age_policy": {
            "minimum_password_age_days": 1,
            "maximum_password_age_days": 120,
        }
    })

    assert findings[1].status == Status.FAIL


def test_inconsistent_password_age():
    findings = PasswordAgeAudit().assess({
        "password_age_policy": {
            "minimum_password_age_days": 30,
            "maximum_password_age_days": 15,
        }
    })

    assert findings[2].status == Status.FAIL


def test_no_periodic_expiration():
    findings = PasswordAgeAudit().assess({
        "password_age_policy": {
            "minimum_password_age_days": 1,
            "maximum_password_age_days": 0,
        }
    })

    assert findings[1].status == Status.NOT_APPLICABLE
    assert findings[2].status == Status.NOT_APPLICABLE


@pytest.mark.parametrize("value", ["1", True, -1])
def test_invalid_password_age(value):
    findings = PasswordAgeAudit().assess({
        "password_age_policy": {
            "minimum_password_age_days": value,
            "maximum_password_age_days": 90,
        }
    })

    assert findings[0].status == Status.ERROR
    assert findings[2].status == Status.ERROR


def test_minimum_age_failure():
    findings = PasswordAgeAudit().assess({
        "password_age_policy": {
            "minimum_password_age_days": 0,
        }
    })

    assert findings[0].status == Status.FAIL


def test_expiration_required():
    baseline = PasswordAgeBaseline(
        maximum_password_age_days=90
    )

    findings = PasswordAgeAudit(baseline).assess({
        "password_age_policy": {
            "maximum_password_age_days": 0,
        }
    })

    assert findings[1].status == Status.FAIL
