from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import AuthenticationBaseline
from adsentinel.core.evaluation import evaluate_boolean
from adsentinel.core.models import Severity, Status
from adsentinel.modules.authentication import AuthenticationAudit

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "authentication_configuration.json"
)


def compliant_configuration():
    return {
        "authentication": AuthenticationBaseline().model_dump()
    }


def test_compliant_authentication():
    findings = AuthenticationAudit().assess(
        compliant_configuration()
    )

    assert len(findings) == 6
    assert all(f.status == Status.PASS for f in findings)


def test_missing_authentication():
    findings = AuthenticationAudit().assess({})

    assert len(findings) == 6
    assert all(
        f.status == Status.NOT_ASSESSED for f in findings
    )


def test_partial_authentication():
    config = compliant_configuration()

    del config["authentication"]["ldap_signing_enforced"]

    findings = AuthenticationAudit().assess(config)

    assert findings[0].status == Status.NOT_ASSESSED
    assert sum(f.status == Status.PASS for f in findings) == 5


def test_unique_control_ids():
    findings = AuthenticationAudit().assess({})

    assert len({f.finding_id for f in findings}) == 6


def test_severity_classification():
    findings = AuthenticationAudit().assess({})

    assert all(
        f.severity == Severity.HIGH for f in findings
    )


def test_assessment_method():
    findings = AuthenticationAudit().assess(
        compliant_configuration()
    )

    assert all(
        f.assessment_method == "configuration_review"
        for f in findings
    )


def test_custom_authentication_baseline():
    baseline = AuthenticationBaseline(
        ldap_channel_binding_enforced=False
    )

    config = compliant_configuration()

    config["authentication"][
        "ldap_channel_binding_enforced"
    ] = False

    findings = AuthenticationAudit(baseline).assess(config)

    assert findings[1].status == Status.PASS
    assert findings[1].expected_value is False


def test_authentication_configuration_import():
    config = load_configuration(FIXTURE)

    findings = AuthenticationAudit().assess(
        config.assessment_data()
    )

    assert len(findings) == 6
    assert all(f.status == Status.PASS for f in findings)


@pytest.mark.parametrize(
    "observed,expected,status",
    [
        (True, True, Status.PASS),
        (False, False, Status.PASS),
        (True, False, Status.FAIL),
        (False, True, Status.FAIL),
        (None, True, Status.NOT_ASSESSED),
        (None, False, Status.NOT_ASSESSED),
        ("true", True, Status.ERROR),
        (1, True, Status.ERROR),
        (0, False, Status.ERROR),
        ([], True, Status.ERROR),
        (True, None, Status.ERROR),
        (True, "true", Status.ERROR),
    ],
)
def test_boolean_evaluation(observed, expected, status):
    assert evaluate_boolean(observed, expected) == status


@pytest.mark.parametrize("value", ["true", 1, []])
def test_invalid_configuration_value(value):
    config = compliant_configuration()

    config["authentication"]["ldap_signing_enforced"] = value

    findings = AuthenticationAudit().assess(config)

    assert findings[0].status == Status.ERROR


def test_failed_baseline_comparison():
    assert evaluate_boolean(False, True) == Status.FAIL
    assert evaluate_boolean(True, False) == Status.FAIL
