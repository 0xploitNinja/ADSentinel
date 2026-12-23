import json
from pathlib import Path

from typer.testing import CliRunner

from adsentinel.cli import app

runner = CliRunner()

FIXTURES = Path(__file__).parent / "fixtures"


def test_complete_strict_assessment():
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "expanded_assurance_configuration.json"),
            "--require-complete",
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 0
    assert "Assessment status: Complete" in result.output
    assert "Passed: 149" in result.output


def test_incomplete_strict_assessment():
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "domain_configuration.json"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert "Assessment status: Incomplete" in result.output


def test_incomplete_non_strict_assessment():
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "domain_configuration.json"),
        ],
    )

    assert result.exit_code == 0
    assert "Assessment status: Incomplete" in result.output


def test_complete_json_report(tmp_path):
    output = tmp_path / "complete.json"

    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "expanded_assurance_configuration.json"),
            "--output", str(output),
            "--require-complete",
        ],
    )

    assert result.exit_code == 0

    report = json.loads(output.read_text())
    summary = report["summary"]

    assert summary["total_controls"] == 150
    assert summary["applicable_controls"] == 149
    assert summary["assessed_controls"] == 149
    assert summary["assessment_completeness"] == 100.0
    assert summary["is_complete"] is True
    assert summary["status_counts"]["Not Applicable"] == 1


def test_incomplete_json_report(tmp_path):
    output = tmp_path / "incomplete.json"

    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "domain_configuration.json"),
            "--output", str(output),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert output.exists()

    report = json.loads(output.read_text())

    assert report["summary"]["is_complete"] is False
    assert report["summary"]["assessment_completeness"] == 2.68


def test_import_error_precedence(tmp_path):
    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(tmp_path / "missing.json"),
            "--require-complete",
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 2


def test_incomplete_precedence(tmp_path):
    config = tmp_path / "partial.json"

    config.write_text(
        '{"domain": "lab.example.com", '
        '"password_policy": {"minimum_password_length": 8}}'
    )

    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(config),
            "--require-complete",
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 3


def test_historical_gpo_fixture_requires_acl_evidence(tmp_path):
    output = tmp_path / "historical-gpo.json"

    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "advanced_group_policy_configuration.json"),
            "--output", str(output),
            "--require-complete",
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 3
    assert "Assessment status: Incomplete" in result.output
    assert output.is_file()

    report = json.loads(output.read_text())
    summary = report["summary"]

    assert summary["total_controls"] == 150
    assert summary["applicable_controls"] == 149
    assert summary["assessed_controls"] == 74
    assert summary["assessment_completeness"] == 49.66
    assert summary["is_complete"] is False

    assert summary["status_counts"]["Pass"] == 74
    assert summary["status_counts"]["Fail"] == 0
    assert summary["status_counts"]["Not Assessed"] == 75
    assert summary["status_counts"]["Not Applicable"] == 1
    assert summary["status_counts"]["Error"] == 0

    acl_findings = [
        finding
        for finding in report["findings"]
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
