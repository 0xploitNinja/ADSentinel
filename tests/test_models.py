from adsentinel.core.models import (
    AssessmentResult,
    Finding,
    Severity,
    Status,
)


def test_finding_creation():
    finding = Finding(
        finding_id="ADS-TEST-001",
        title="Example Security Control",
        category="Configuration",
        severity=Severity.MEDIUM,
        status=Status.FAIL,
        description="Synthetic configuration test.",
        observed_value=False,
        expected_value=True,
    )

    assert finding.status == Status.FAIL
    assert finding.severity == Severity.MEDIUM
    assert finding.compliance == []


def test_empty_assessment():
    result = AssessmentResult(
        assessment_id="TEST-001",
        domain="lab.example.com",
    )

    assert result.total_checks == 0
    assert result.security_score is None


def test_assessment_score():
    findings = [
        Finding(
            finding_id=f"ADS-TEST-{index}",
            title="Example Control",
            category="Configuration",
            severity=Severity.LOW,
            status=status,
            description="Synthetic test.",
        )
        for index, status in enumerate(
            [
                Status.PASS,
                Status.FAIL,
                Status.NOT_ASSESSED,
            ]
        )
    ]

    result = AssessmentResult(
        assessment_id="TEST-002",
        domain="lab.example.com",
        findings=findings,
    )

    assert result.total_checks == 3
    assert result.passed_checks == 1
    assert result.failed_checks == 1
    assert result.security_score == 50.0
