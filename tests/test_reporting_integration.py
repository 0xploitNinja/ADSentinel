import base64
import hashlib
import json
import re
from pathlib import Path

from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.html_report import generate_html_report
from adsentinel.reporting.json_report import generate_json_report

FIXTURES = Path(__file__).parent / "fixtures"
COMPLETE = FIXTURES / "audit_logging_configuration.json"
INCOMPLETE = FIXTURES / "group_policy_configuration.json"

runner = CliRunner()


def assessment():
    config = load_configuration(COMPLETE)

    return build_engine().run(
        config.domain,
        config.assessment_data(),
    )


def test_cli_html_export(tmp_path):
    output = tmp_path / "assessment.html"

    result = runner.invoke(
        app,
        ["audit", "-c", str(COMPLETE), "-o", str(output)],
    )

    assert result.exit_code == 0
    assert output.is_file()
    assert "ADSentinel" in output.read_text()


def test_cli_json_export(tmp_path):
    output = tmp_path / "assessment.json"

    result = runner.invoke(
        app,
        ["audit", "-c", str(COMPLETE), "-o", str(output)],
    )

    assert result.exit_code == 0

    report = json.loads(output.read_text())

    summary = report["summary"]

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

    certificate_findings = [
        finding
        for finding in report["findings"]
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


def test_cli_uppercase_html_extension(tmp_path):
    output = tmp_path / "assessment.HTML"

    result = runner.invoke(
        app,
        ["audit", "-c", str(COMPLETE), "-o", str(output)],
    )

    assert result.exit_code == 0
    assert output.is_file()


def test_cli_invalid_report_extension(tmp_path):
    output = tmp_path / "assessment.txt"

    result = runner.invoke(
        app,
        ["audit", "-c", str(COMPLETE), "-o", str(output)],
    )

    assert result.exit_code == 2
    assert not output.exists()


def test_cli_html_overwrite_prevention(tmp_path):
    output = tmp_path / "assessment.html"
    output.write_text("existing report")

    result = runner.invoke(
        app,
        ["audit", "-c", str(COMPLETE), "-o", str(output)],
    )

    assert result.exit_code == 2
    assert output.read_text() == "existing report"


def test_incomplete_html_export(tmp_path):
    output = tmp_path / "incomplete.html"

    result = runner.invoke(
        app,
        [
            "audit",
            "-c", str(INCOMPLETE),
            "-o", str(output),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert output.is_file()
    assert "Incomplete" in output.read_text()


def test_failed_assessment_html_export(tmp_path):
    output = tmp_path / "failed.html"
    baseline = tmp_path / "baseline.json"

    baseline.write_text(json.dumps({
        "audit_logging": {
            "minimum_security_log_retention_days": 365
        }
    }))

    result = runner.invoke(
        app,
        [
            "audit",
            "-c", str(COMPLETE),
            "-b", str(baseline),
            "-o", str(output),
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 1
    assert output.is_file()
    assert "97.96%" in output.read_text()


def test_filter_controls():
    html = generate_html_report(assessment())

    for element_id in (
        "finding-search",
        "severity-filter",
        "status-filter",
        "category-filter",
        "reset-filters",
        "finding-counter",
    ):
        assert f'id="{element_id}"' in html


def test_finding_filter_attributes():
    html = generate_html_report(assessment())

    assert 'data-severity="High"' in html
    assert 'data-status="Pass"' in html
    assert 'data-category="Security Monitoring"' in html


def test_script_integrity():
    html = generate_html_report(assessment())

    scripts = re.findall(
        r"<script>(.*?)</script>",
        html,
        flags=re.DOTALL,
    )

    assert len(scripts) == 1

    digest = base64.b64encode(
        hashlib.sha256(scripts[0].encode("utf-8")).digest()
    ).decode("ascii")

    assert f"script-src 'sha256-{digest}'" in html
    assert "script-src 'unsafe-inline'" not in html


def test_no_external_script_dependencies():
    html = generate_html_report(assessment())

    assert "<script src=" not in html
    assert "<iframe" not in html
    assert "<link" not in html


def test_methodology_status_totals():
    report = generate_json_report(assessment())

    for statistics in report["summary"]["assessment_methods"].values():
        assert statistics["total"] == sum(
            statistics[key]
            for key in (
                "passed",
                "failed",
                "not_assessed",
                "not_applicable",
                "errors",
            )
        )


def test_methodology_not_applicable():
    report = generate_json_report(assessment())

    statistics = report["summary"]["assessment_methods"]

    assert statistics["configuration_review"]["not_applicable"] == 1


def test_methodology_error_count():
    result = assessment()
    result.findings[0].status = Status.ERROR

    report = generate_json_report(result)

    statistics = report["summary"]["assessment_methods"]

    assert statistics["configuration_review"]["errors"] == 1


def test_filter_attribute_escaping():
    result = assessment()

    result.findings[0].category = 'Example "quoted" category'

    html = generate_html_report(result)

    assert 'data-category="Example "quoted" category"' not in html
    assert "&#34;quoted&#34;" in html
