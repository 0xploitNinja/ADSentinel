import pytest

from adsentinel.core.baseline import AccessControlBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.modules.access_control import AccessControlAudit

FIELDS = tuple(AccessControlBaseline.model_fields)

CONTROL_IDS = tuple(
    f"ADS-ACL-{number:03d}"
    for number in range(1, 13)
)

CONTROLS = tuple(zip(CONTROL_IDS, FIELDS, strict=True))


def get_finding(module, control_id, configuration):
    return next(
        finding
        for finding in module.assess(configuration)
        if finding.finding_id == control_id
    )


def make_configuration(field, observed, evidence):
    return {
        "access_control": {
            field: observed,
            "evidence_references": {
                field: evidence,
            },
        }
    }


def test_module_metadata():
    module = AccessControlAudit()

    assert module.module_id == "ADS-ACL"
    assert module.name == "Access Control Governance"
    assert module.category == "Access Control Security"
    assert module.description


def test_control_inventory():
    findings = AccessControlAudit().assess({})

    assert len(findings) == 12

    assert tuple(
        finding.finding_id
        for finding in findings
    ) == CONTROL_IDS

    assert len({
        finding.finding_id
        for finding in findings
    }) == 12


def test_severity_distribution():
    findings = AccessControlAudit().assess({})

    assert sum(
        finding.severity == Severity.HIGH
        for finding in findings
    ) == 9

    assert sum(
        finding.severity == Severity.MEDIUM
        for finding in findings
    ) == 3


def test_missing_configuration():
    findings = AccessControlAudit().assess({})

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in findings
    )


def test_empty_policy():
    findings = AccessControlAudit().assess({
        "access_control": {}
    })

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in findings
    )


@pytest.mark.parametrize("control_id,field", CONTROLS)
@pytest.mark.parametrize(
    "observed,expected",
    [
        (True, Status.PASS),
        (False, Status.FAIL),
        (None, Status.NOT_ASSESSED),
        ("invalid", Status.ERROR),
        (1, Status.ERROR),
        (0, Status.ERROR),
    ],
)
def test_attestation_status(
    control_id,
    field,
    observed,
    expected,
):
    finding = get_finding(
        AccessControlAudit(),
        control_id,
        make_configuration(
            field,
            observed,
            "LAB-ACL-EVIDENCE",
        ),
    )

    assert finding.status == expected


@pytest.mark.parametrize("control_id,field", CONTROLS)
@pytest.mark.parametrize("evidence", [None, "", "   "])
def test_missing_evidence(control_id, field, evidence):
    finding = get_finding(
        AccessControlAudit(),
        control_id,
        make_configuration(field, True, evidence),
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("control_id,field", CONTROLS)
@pytest.mark.parametrize("evidence", [123, True, [], {}])
def test_invalid_evidence(control_id, field, evidence):
    finding = get_finding(
        AccessControlAudit(),
        control_id,
        make_configuration(field, True, evidence),
    )

    assert finding.status == Status.ERROR
    assert finding.evidence_reference is None


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_disabled_requirement(control_id, field):
    baseline = AccessControlBaseline(**{
        field: False
    })

    finding = get_finding(
        AccessControlAudit(baseline),
        control_id,
        make_configuration(
            field,
            True,
            "LAB-ACL-EVIDENCE",
        ),
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None
    assert finding.expected_value is None
    assert finding.evidence_reference is None
    assert not finding.impact
    assert not finding.remediation


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_failed_finding_metadata(control_id, field):
    finding = get_finding(
        AccessControlAudit(),
        control_id,
        make_configuration(
            field,
            False,
            "LAB-ACL-EVIDENCE",
        ),
    )

    assert finding.status == Status.FAIL
    assert finding.observed_value is False
    assert finding.expected_value is True
    assert finding.impact
    assert finding.remediation
    assert finding.verification


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_passed_finding_metadata(control_id, field):
    finding = get_finding(
        AccessControlAudit(),
        control_id,
        make_configuration(
            field,
            True,
            "LAB-ACL-EVIDENCE",
        ),
    )

    assert finding.status == Status.PASS
    assert finding.observed_value is True
    assert finding.expected_value is True

    assert finding.evidence_reference == (
        "LAB-ACL-EVIDENCE"
    )

    assert finding.assessment_method == (
        "manual_attestation"
    )

    assert finding.category == (
        "Access Control Security"
    )

    assert not finding.impact
    assert not finding.remediation

    assert (
        "Effective permissions are not independently verified."
        in finding.description
    )


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_control_isolation(control_id, field):
    findings = AccessControlAudit().assess(
        make_configuration(
            field,
            True,
            "LAB-ACL-EVIDENCE",
        )
    )

    for finding in findings:
        expected = (
            Status.PASS
            if finding.finding_id == control_id
            else Status.NOT_ASSESSED
        )

        assert finding.status == expected
