import pytest

from adsentinel.collectors.applicability_filter import (
    apply_scope_applicability,
)
from adsentinel.collectors.control_applicability import (
    ControlApplicability,
    ControlScope,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.core.models import (
    AssessmentResult,
    Finding,
    Severity,
    Status,
)

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"

DOMAIN_CONTROL = "ADS-TEST-001"
CONTROLLER_CONTROL = "ADS-TEST-002"
SHARED_CONTROL = "ADS-TEST-003"
UNKNOWN_CONTROL = "ADS-TEST-004"


def make_finding(control_id, status=Status.PASS):
    return Finding(
        finding_id=control_id,
        title="Synthetic security control",
        category="Synthetic assessment",
        severity=Severity.HIGH,
        status=status,
        description="Original assessment description.",
        observed_value=True,
        expected_value=True,
        evidence_reference="LAB-EVIDENCE-001",
        impact="Synthetic impact.",
        remediation="Synthetic remediation.",
        verification="Synthetic verification.",
    )


@pytest.fixture
def assessment():
    return AssessmentResult(
        assessment_id="synthetic-assessment",
        domain=DOMAIN,
        findings=[
            make_finding(DOMAIN_CONTROL),
            make_finding(
                CONTROLLER_CONTROL,
                Status.FAIL,
            ),
            make_finding(SHARED_CONTROL),
            make_finding(UNKNOWN_CONTROL),
        ],
    )


@pytest.fixture
def policy():
    return ControlApplicability(
        policy_version="0.1.0-test",
        assignments={
            DOMAIN_CONTROL: ControlScope.DOMAIN,
            CONTROLLER_CONTROL: ControlScope.DOMAIN_CONTROLLER,
            SHARED_CONTROL: ControlScope.BOTH,
        },
    )


@pytest.fixture
def domain_scope():
    return EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )


@pytest.fixture
def controller_scope():
    return EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=DC01,
    )


def get_finding(result, control_id):
    return next(
        finding
        for finding in result.assessment.findings
        if finding.finding_id == control_id
    )


def test_domain_scope_filtering(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert [
        finding.status
        for finding in result.assessment.findings
    ] == [
        Status.PASS,
        Status.NOT_APPLICABLE,
        Status.PASS,
        Status.NOT_ASSESSED,
    ]


def test_controller_scope_filtering(
    assessment,
    controller_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        controller_scope,
        policy,
    )

    assert [
        finding.status
        for finding in result.assessment.findings
    ] == [
        Status.NOT_APPLICABLE,
        Status.FAIL,
        Status.PASS,
        Status.NOT_ASSESSED,
    ]


def test_domain_scope_preserved(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert result.scope == domain_scope
    assert result.controller_id is None


def test_controller_scope_preserved(
    assessment,
    controller_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        controller_scope,
        policy,
    )

    assert result.scope == controller_scope
    assert result.controller_id == DC01


def test_control_inventory_preserved(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert result.assessment.total_checks == 4

    assert [
        finding.finding_id
        for finding in result.assessment.findings
    ] == [
        finding.finding_id
        for finding in assessment.findings
    ]


def test_applicable_control_preserved(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert get_finding(
        result,
        DOMAIN_CONTROL,
    ) == assessment.findings[0]


def test_applicable_failure_preserved(
    assessment,
    controller_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        controller_scope,
        policy,
    )

    finding = get_finding(
        result,
        CONTROLLER_CONTROL,
    )

    assert finding.status == Status.FAIL
    assert finding == assessment.findings[1]


def test_shared_control_preserved_in_both_scopes(
    assessment,
    domain_scope,
    controller_scope,
    policy,
):
    for scope in (domain_scope, controller_scope):
        result = apply_scope_applicability(
            assessment,
            scope,
            policy,
        )

        assert get_finding(
            result,
            SHARED_CONTROL,
        ) == assessment.findings[2]


@pytest.mark.parametrize(
    "control_id",
    (
        CONTROLLER_CONTROL,
        UNKNOWN_CONTROL,
    ),
)
def test_excluded_observed_value_removed(
    assessment,
    domain_scope,
    policy,
    control_id,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert get_finding(
        result,
        control_id,
    ).observed_value is None


@pytest.mark.parametrize(
    "control_id",
    (
        CONTROLLER_CONTROL,
        UNKNOWN_CONTROL,
    ),
)
def test_excluded_evidence_reference_removed(
    assessment,
    domain_scope,
    policy,
    control_id,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert get_finding(
        result,
        control_id,
    ).evidence_reference is None


@pytest.mark.parametrize(
    "control_id",
    (
        CONTROLLER_CONTROL,
        UNKNOWN_CONTROL,
    ),
)
def test_excluded_guidance_removed(
    assessment,
    domain_scope,
    policy,
    control_id,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    finding = get_finding(result, control_id)

    assert finding.impact == ""
    assert finding.remediation == ""
    assert finding.verification == ""


def test_not_applicable_description(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    finding = get_finding(
        result,
        CONTROLLER_CONTROL,
    )

    assert "outside" in finding.description.lower()
    assert policy.policy_version in finding.description


def test_unclassified_description(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    finding = get_finding(
        result,
        UNKNOWN_CONTROL,
    )

    assert "unclassified" in finding.description.lower()
    assert policy.policy_version in finding.description


def test_expected_value_preserved(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert get_finding(
        result,
        CONTROLLER_CONTROL,
    ).expected_value is True


def test_original_assessment_unchanged(
    assessment,
    domain_scope,
    policy,
):
    original = assessment.model_dump_json()

    apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert assessment.model_dump_json() == original


def test_original_policy_unchanged(
    assessment,
    domain_scope,
    policy,
):
    original = policy.model_dump_json()

    apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert policy.model_dump_json() == original


def test_filtered_assessment_is_independent(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert result.assessment is not assessment

    for filtered, original in zip(
        result.assessment.findings,
        assessment.findings,
        strict=True,
    ):
        assert filtered is not original


def test_independent_scope_results(
    assessment,
    domain_scope,
    controller_scope,
    policy,
):
    first = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    second = apply_scope_applicability(
        assessment,
        controller_scope,
        policy,
    )

    assert first.assessment is not second.assessment

    assert get_finding(
        first,
        DOMAIN_CONTROL,
    ).status == Status.PASS

    assert get_finding(
        second,
        DOMAIN_CONTROL,
    ).status == Status.NOT_APPLICABLE


def test_unclassified_prevents_completeness(
    assessment,
    domain_scope,
    policy,
):
    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert not result.is_complete
    assert result.assessment.assessed_checks == 2
    assert result.assessment.applicable_checks == 3


def test_fully_classified_assessment_can_be_complete(
    assessment,
    domain_scope,
    policy,
):
    complete_policy = ControlApplicability(
        policy_version="0.1.0-test",
        assignments={
            **policy.assignments,
            UNKNOWN_CONTROL: ControlScope.DOMAIN,
        },
    )

    result = apply_scope_applicability(
        assessment,
        domain_scope,
        complete_policy,
    )

    assert result.is_complete


def test_empty_policy_marks_controls_unclassified(
    assessment,
    domain_scope,
):
    policy = ControlApplicability(
        policy_version="0.1.0-test",
    )

    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in result.assessment.findings
    )

    assert not result.is_complete


@pytest.mark.parametrize(
    "status",
    (
        Status.PASS,
        Status.FAIL,
        Status.NOT_ASSESSED,
        Status.NOT_APPLICABLE,
    ),
)
def test_applicable_status_preserved(
    assessment,
    domain_scope,
    policy,
    status,
):
    assessment.findings[0].status = status

    result = apply_scope_applicability(
        assessment,
        domain_scope,
        policy,
    )

    assert get_finding(
        result,
        DOMAIN_CONTROL,
    ).status == status


def test_unknown_scope_rejected(
    assessment,
    policy,
):
    scope = EvidenceScope(
        scope_type=ScopeType.UNKNOWN,
        domain=DOMAIN,
    )

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            scope,
            policy,
        )


def test_domain_mismatch_rejected(
    assessment,
    policy,
):
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain="other.example.com",
    )

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            scope,
            policy,
        )


def test_case_insensitive_domain_matching(
    assessment,
    policy,
):
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN.upper(),
    )

    result = apply_scope_applicability(
        assessment,
        scope,
        policy,
    )

    assert result.scope_key[1] == DOMAIN


def test_empty_assessment_rejected(
    assessment,
    domain_scope,
    policy,
):
    assessment.findings = []

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            domain_scope,
            policy,
        )


@pytest.mark.parametrize(
    "index",
    (0, 1, 2, 3),
)
def test_error_findings_rejected(
    assessment,
    domain_scope,
    policy,
    index,
):
    assessment.findings[index].status = Status.ERROR

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            domain_scope,
            policy,
        )


def test_duplicate_control_inventory_rejected(
    assessment,
    domain_scope,
    policy,
):
    assessment.findings.append(
        make_finding(DOMAIN_CONTROL)
    )

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            domain_scope,
            policy,
        )


def test_unexpected_policy_assignment_rejected(
    assessment,
    domain_scope,
    policy,
):
    policy.assignments["ADS-TEST-999"] = (
        ControlScope.DOMAIN
    )

    with pytest.raises(ValueError):
        apply_scope_applicability(
            assessment,
            domain_scope,
            policy,
        )


def test_invalid_mutated_policy_rejected(
    assessment,
    domain_scope,
    policy,
):
    policy.assignments[DOMAIN_CONTROL] = "invalid"

    with (
        pytest.warns(
            UserWarning,
            match="Pydantic serializer warnings",
        ),
        pytest.raises(ValueError),
    ):
        apply_scope_applicability(
            assessment,
            domain_scope,
            policy,
        )
