from adsentinel.core.models import (
    AssessmentResult,
    Finding,
    Severity,
    Status,
)


def make_result(statuses):
    return AssessmentResult(
        assessment_id="synthetic-assessment",
        domain="lab.example.com",
        findings=[
            Finding(
                finding_id=f"TEST-{index}",
                title="Synthetic control",
                category="Testing",
                severity=Severity.LOW,
                status=status,
                description="Synthetic assessment.",
            )
            for index, status in enumerate(statuses)
        ],
    )


def test_complete_assessment():
    result = make_result([Status.PASS, Status.FAIL])

    assert result.assessment_completeness == 100.0
    assert result.is_complete
    assert result.security_score == 50.0


def test_incomplete_assessment():
    result = make_result([
        Status.PASS,
        Status.NOT_ASSESSED,
        Status.ERROR,
    ])

    assert result.assessment_completeness == 33.33
    assert not result.is_complete


def test_not_applicable_exclusion():
    result = make_result([
        Status.PASS,
        Status.NOT_APPLICABLE,
    ])

    assert result.applicable_checks == 1
    assert result.assessment_completeness == 100.0
    assert result.is_complete


def test_empty_assessment():
    result = make_result([])

    assert result.assessment_completeness is None
    assert not result.is_complete


def test_all_controls_not_applicable():
    result = make_result([Status.NOT_APPLICABLE])

    assert result.assessment_completeness is None
    assert not result.is_complete
