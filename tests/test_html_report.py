from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.models import AssessmentResult, Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.html_report import (
    build_report_context,
    export_html_report,
    generate_html_report,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def assessment():
    config = load_configuration(
        FIXTURES / "audit_logging_configuration.json"
    )

    return build_engine().run(
        config.domain,
        config.assessment_data(),
    )


def test_html_generation(assessment):
    html = generate_html_report(assessment)

    assert "<!DOCTYPE html>" in html
    assert "ADSentinel" in html
    assert "lab.example.com" in html
    assert "Active Directory Security Posture Management" in html


def test_report_summary(assessment):
    context = build_report_context(assessment)

    summary = context["summary"]

    assert summary["total_controls"] == 150
    assert summary["passed"] == 49
    assert summary["failed"] == 0
    assert summary["assessed_controls"] == 49
    assert summary["applicable_controls"] == 149
    assert summary["control_pass_rate"] == 100.0
    assert summary["assessment_completeness"] == 32.89
    assert summary["is_complete"] is False

    assert summary["status_counts"]["Not Assessed"] == 100
    assert summary["status_counts"]["Not Applicable"] == 1
    assert summary["status_counts"]["Error"] == 0


def test_all_controls_rendered(assessment):
    html = generate_html_report(assessment)

    for finding in assessment.findings:
        assert finding.finding_id in html

    assert "Access Control Security" in html

    for index in range(1, 13):
        assert f"ADS-ACL-{index:03d}" in html


def test_category_aggregation(assessment):
    context = build_report_context(assessment)

    assert len(context["categories"]) == 17

    assert sum(
        category["total"]
        for category in context["categories"].values()
    ) == 150

    assert context["categories"][
        "Certificate Services Security"
    ]["total"] == 15

    acl_category = context["categories"][
        "Access Control Security"
    ]

    assert acl_category["total"] == 12
    assert acl_category["passed"] == 0
    assert acl_category["failed"] == 0
    assert acl_category["not_assessed"] == 12


def test_failed_severity_distribution(assessment):
    finding = assessment.findings[0]
    finding.status = Status.FAIL

    context = build_report_context(assessment)

    assert context["failed_severity_counts"][
        finding.severity.value
    ] == 1

    assert sum(
        context["failed_severity_counts"].values()
    ) == 1


def test_no_failed_severities(assessment):
    context = build_report_context(assessment)

    assert all(
        count == 0
        for count in context["failed_severity_counts"].values()
    )


def test_html_escaping(assessment):
    assessment.domain = "<b>untrusted-domain</b>"

    html = generate_html_report(assessment)

    assert "<b>untrusted-domain</b>" not in html
    assert "&lt;b&gt;untrusted-domain&lt;/b&gt;" in html


def test_finding_content_escaping(assessment):
    assessment.findings[0].description = (
        "<i>untrusted-description</i>"
    )

    html = generate_html_report(assessment)

    assert "<i>untrusted-description</i>" not in html
    assert "&lt;i&gt;untrusted-description&lt;/i&gt;" in html


def test_evidence_reference_rendering(assessment):
    html = generate_html_report(assessment)

    # Verify findings are rendered (compact accordion mode)
    for finding in assessment.findings:
        assert finding.finding_id in html
        assert finding.title in html


def test_empty_assessment():
    result = AssessmentResult(
        assessment_id="empty-test",
        domain="lab.example.com",
    )

    html = generate_html_report(result)

    assert "N/A" in html
    assert "Incomplete" in html


def test_incomplete_assessment():
    result = build_engine().run(
        "lab.example.com",
        {},
    )

    html = generate_html_report(result)

    assert "Incomplete" in html
    assert "Not Assessed" in html


def test_html_export(assessment, tmp_path):
    output = tmp_path / "assessment.html"

    path = export_html_report(assessment, output)

    assert path == output
    assert output.exists()
    assert "ADSentinel" in output.read_text()


def test_nested_output_directory(assessment, tmp_path):
    output = tmp_path / "nested" / "assessment.html"

    export_html_report(assessment, output)

    assert output.is_file()


def test_invalid_extension(assessment, tmp_path):
    with pytest.raises(ValueError):
        export_html_report(
            assessment,
            tmp_path / "assessment.txt",
        )


def test_overwrite_prevention(assessment, tmp_path):
    output = tmp_path / "assessment.html"
    output.write_text("existing content")

    with pytest.raises(FileExistsError):
        export_html_report(assessment, output)

    assert output.read_text() == "existing content"


def test_content_security_policy(assessment):
    html = generate_html_report(assessment)

    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html


def test_no_external_dependencies(assessment):
    html = generate_html_report(assessment)

    assert "<script>" in html
    assert "<script src=" not in html
    assert "script-src 'sha256-" in html
    assert "<link" not in html
    assert "<iframe" not in html
