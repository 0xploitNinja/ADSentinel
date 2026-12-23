from adsentinel.core.baseline import PasswordPolicyBaseline
from adsentinel.core.models import Status
from adsentinel.modules.password_policy import PasswordPolicyAudit


def test_compliant_password_policy():
    module = PasswordPolicyAudit()

    findings = module.assess({
        "password_policy": {
            "minimum_password_length": 14,
            "password_history_count": 24,
            "complexity_enabled": True,
            "reversible_encryption_enabled": False,
        }
    })

    assert len(findings) == 4
    assert all(f.status == Status.PASS for f in findings)


def test_noncompliant_password_policy():
    module = PasswordPolicyAudit()

    findings = module.assess({
        "password_policy": {
            "minimum_password_length": 8,
            "password_history_count": 0,
            "complexity_enabled": False,
            "reversible_encryption_enabled": True,
        }
    })

    assert len(findings) == 4
    assert all(f.status == Status.FAIL for f in findings)


def test_missing_password_policy():
    findings = PasswordPolicyAudit().assess({})

    assert len(findings) == 4

    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )


def test_partial_password_policy():
    findings = PasswordPolicyAudit().assess({
        "password_policy": {
            "minimum_password_length": 16,
        }
    })

    assert findings[0].status == Status.PASS

    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings[1:]
    )


def test_custom_baseline():
    baseline = PasswordPolicyBaseline(
        minimum_password_length=16
    )

    module = PasswordPolicyAudit(baseline)

    findings = module.assess({
        "password_policy": {
            "minimum_password_length": 14,
        }
    })

    assert findings[0].status == Status.FAIL


def test_invalid_value_type():
    findings = PasswordPolicyAudit().assess({
        "password_policy": {
            "minimum_password_length": "14",
        }
    })

    assert findings[0].status == Status.ERROR
