import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.reporting.scoped_html_report import (
    build_scoped_report_context,
    export_scoped_html_report,
    generate_scoped_html_report,
)
from adsentinel.reporting.scoped_json_report import (
    export_scoped_json_report,
    generate_scoped_json_report,
)

runner = CliRunner()

MANIFEST = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "collection_manifest.json"
)


@pytest.fixture
def assessment():
    return execute_manifest(
        load_collection_manifest(MANIFEST)
    )


def test_json_report_metadata(assessment):
    report = generate_scoped_json_report(assessment)

    assert report["report_version"] == "1.0"
    assert report["report_type"] == "scoped_assessment"
    assert report["project_name"] == "ADSentinel"
    assert report["author"] == "ADSentinel"
    assert report["domain"] == "lab.example.com"
    assert report["assessment_mode"] == "offline"
    assert report["report_id"]
    assert report["generated_at"]


def test_json_report_summary(assessment):
    summary = generate_scoped_json_report(
        assessment
    )["summary"]

    assert summary["assessment_scopes"] == 1
    assert summary["total_control_instances"] == 150
    assert summary["applicable_control_instances"] == 136
    assert summary["assessed_control_instances"] == 9
    assert summary["passed"] == 9
    assert summary["failed"] == 0
    assert summary["control_pass_rate"] == 100
    assert summary["assessment_completeness"] == 6.62
    assert not summary["is_complete"]


def test_json_status_accounting(assessment):
    summary = generate_scoped_json_report(
        assessment
    )["summary"]

    assert sum(summary["status_counts"].values()) == 150
    assert summary["status_counts"]["Pass"] == 9
    assert summary["status_counts"]["Not Assessed"] == 127
    assert summary["status_counts"]["Not Applicable"] == 14
    assert summary["status_counts"]["Fail"] == 0
    assert summary["status_counts"]["Error"] == 0


def test_json_scope_findings(assessment):
    report = generate_scoped_json_report(assessment)
    scope = report["scopes"][0]

    assert scope["scope"]["scope_type"] == "domain"
    assert len(scope["assessment"]["findings"]) == 150

    certificate_findings = [
        finding
        for finding in scope["assessment"]["findings"]
        if finding["finding_id"].startswith("ADS-CS-")
    ]

    assert len(certificate_findings) == 15

    assert all(
        finding["status"] == "Not Assessed"
        for finding in certificate_findings
    )

    assert all(
        finding["evidence_reference"] is None
        for finding in certificate_findings
    )

    acl_findings = [
        finding
        for finding in scope["assessment"]["findings"]
        if finding["finding_id"].startswith("ADS-ACL-")
    ]

    assert len(acl_findings) == 12

    assert all(
        finding["status"] == "Not Assessed"
        for finding in acl_findings
    )

    assert all(
        finding["evidence_reference"] is None
        for finding in acl_findings
    )


def test_json_normalization(assessment):
    report = generate_scoped_json_report(assessment)
    normalized = report["scopes"][0]["normalization"]

    assert normalized["total_fields"] == 149
    assert normalized["resolved_fields"] == 9
    assert normalized["conflicting_fields"] == 0
    assert normalized["unavailable_fields"] == 140
    assert len(normalized["collection_ids"]) == 2


def test_json_observation_provenance(assessment):
    report = generate_scoped_json_report(assessment)

    observations = (
        report["scopes"][0]["normalization"]["observations"]
    )

    evidence = [
        source
        for observation in observations
        for source in observation["observations"]
    ]

    assert evidence

    for source in evidence:
        assert source["evidence_id"]
        assert source["collection_id"]
        assert source["collector_id"]


def test_json_limitations(assessment):
    report = generate_scoped_json_report(assessment)

    assert report["limitations"]
    assert report["unclassified_controls"] == []
    assert report["unknown_collections"] == []


def test_json_export(assessment, tmp_path):
    output = tmp_path / "assessment.json"

    assert export_scoped_json_report(
        assessment, output
    ) == output

    report = json.loads(
        output.read_text(encoding="utf-8")
    )

    assert report["report_type"] == "scoped_assessment"


@pytest.mark.parametrize(
    "exporter",
    [
        export_scoped_json_report,
        export_scoped_html_report,
    ],
)
def test_invalid_report_extension(
    assessment,
    tmp_path,
    exporter,
):
    output = tmp_path / "assessment.txt"

    with pytest.raises(ValueError):
        exporter(assessment, output)

    assert not output.exists()


@pytest.mark.parametrize(
    ("exporter", "extension"),
    [
        (export_scoped_json_report, ".json"),
        (export_scoped_html_report, ".html"),
    ],
)
def test_report_overwrite_protection(
    assessment,
    tmp_path,
    exporter,
    extension,
):
    output = tmp_path / f"assessment{extension}"
    output.write_text("original", encoding="utf-8")

    with pytest.raises(FileExistsError):
        exporter(assessment, output)

    assert output.read_text(
        encoding="utf-8"
    ) == "original"


def test_html_context_categories(assessment):
    report = build_scoped_report_context(assessment)

    assert len(report["categories"]) == 17

    assert sum(
        item["total"]
        for item in report["categories"].values()
    ) == 150

    certificate_category = report["categories"][
        "Certificate Services Security"
    ]

    assert certificate_category["total"] == 15
    assert certificate_category["passed"] == 0
    assert certificate_category["failed"] == 0
    assert certificate_category["not_assessed"] == 15

    acl_category = report["categories"][
        "Access Control Security"
    ]

    assert acl_category["total"] == 12
    assert acl_category["passed"] == 0
    assert acl_category["failed"] == 0
    assert acl_category["not_assessed"] == 12


def test_html_context_severity_counts(assessment):
    report = build_scoped_report_context(assessment)

    assert sum(
        report["failed_severity_counts"].values()
    ) == 0


def test_html_context_scope(assessment):
    scope = build_scoped_report_context(
        assessment
    )["scopes"][0]

    assert scope["display_name"] == "Domain"
    assert scope["failed_findings"] == []
    assert scope["conflicts"] == []


def test_html_dashboard_sections(assessment):
    content = generate_scoped_html_report(assessment)

    sections = [
        "ADSentinel",
        "Executive Summary",
        "Failed Controls by Severity",
        "Assessment Scope Summary",
        "Security Category Summary",
        "Evidence Normalization",
        "Evidence Conflicts",
        "Detailed Security Findings",
        "Unknown-Scope Evidence",
        "Assessment Limitations",
    ]

    for section in sections:
        assert section in content


def test_html_dashboard_values(assessment):
    content = generate_scoped_html_report(assessment)

    assert "lab.example.com" in content
    assert "6.62%" in content
    assert "ADS-PWD-001" in content
    assert "ADS-CS-001" in content
    assert "ADS-CS-015" in content
    assert "Certificate Services Security" in content
    assert "Access Control Security" in content
    assert "ADS-ACL-001" in content
    assert "ADS-ACL-012" in content
    assert "Incomplete" in content


def test_html_content_security_policy(assessment):
    content = generate_scoped_html_report(assessment)

    assert "Content-Security-Policy" in content
    assert "default-src 'none'" in content
    assert "<script" not in content.lower()


def test_html_escapes_untrusted_content(assessment):
    finding = (
        assessment.aggregation.assessments[0]
        .assessment.findings[0]
    )

    original = finding.description

    try:
        finding.description = "<b>TEST-MARKER</b>"
        content = generate_scoped_html_report(assessment)

        assert "<b>TEST-MARKER</b>" not in content
        assert "&lt;b&gt;TEST-MARKER&lt;/b&gt;" in content
    finally:
        finding.description = original


def test_html_export(assessment, tmp_path):
    output = tmp_path / "assessment.html"

    assert export_scoped_html_report(
        assessment, output
    ) == output

    assert output.is_file()
    assert output.stat().st_size > 0


@pytest.mark.parametrize("extension", [".json", ".html"])
def test_cli_report_export(tmp_path, extension):
    output = tmp_path / f"assessment{extension}"

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(MANIFEST),
            "--output", str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output.is_file()


def test_cli_report_overwrite_protection(tmp_path):
    output = tmp_path / "assessment.json"
    output.write_text("original", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(MANIFEST),
            "--output", str(output),
        ],
    )

    assert result.exit_code == 2
    assert output.read_text(
        encoding="utf-8"
    ) == "original"


def test_cli_invalid_report_format(tmp_path):
    output = tmp_path / "assessment.txt"

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(MANIFEST),
            "--output", str(output),
        ],
    )

    assert result.exit_code == 2
    assert not output.exists()


@pytest.mark.parametrize("extension", [".json", ".html"])
def test_cli_incomplete_report_retention(
    tmp_path,
    extension,
):
    output = tmp_path / f"assessment{extension}"

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(MANIFEST),
            "--output", str(output),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert output.is_file()
    assert output.stat().st_size > 0
