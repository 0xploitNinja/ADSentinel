import json
from pathlib import Path

from typer.testing import CliRunner

from adsentinel.cli import app

runner = CliRunner()

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "domain_configuration.json"
)


def test_info():
    result = runner.invoke(app, ["info"])

    assert result.exit_code == 0
    assert "ADSentinel" in result.output


def test_version():
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert "1.3.0" in result.output


def test_audit():
    result = runner.invoke(
        app, ["audit", "--config", str(FIXTURE)]
    )

    assert result.exit_code == 0
    assert "Passed: 4" in result.output
    assert "Failed: 0" in result.output


def test_missing_configuration(tmp_path):
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(tmp_path / "missing.json"),
        ],
    )

    assert result.exit_code == 2


def test_json_export(tmp_path):
    output = tmp_path / "assessment.json"

    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(FIXTURE),
            "--output", str(output),
        ],
    )

    assert result.exit_code == 0
    assert output.exists()

    report = json.loads(output.read_text())

    assert report["summary"]["passed"] == 4
    assert len(report["findings"]) == 150
    assert report["summary"]["status_counts"]["Not Assessed"] == 145


def test_custom_baseline(tmp_path):
    baseline = tmp_path / "baseline.json"

    baseline.write_text(
        '{"minimum_password_length": 16}'
    )

    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(FIXTURE),
            "--baseline", str(baseline),
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 1
    assert "Failed: 1" in result.output


def test_invalid_baseline(tmp_path):
    baseline = tmp_path / "baseline.json"

    baseline.write_text(
        '{"minimum_password_length": "invalid"}'
    )

    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(FIXTURE),
            "--baseline", str(baseline),
        ],
    )

    assert result.exit_code == 2


def test_report_overwrite_prevention(tmp_path):
    output = tmp_path / "existing.json"
    output.write_text("original content")

    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(FIXTURE),
            "--output", str(output),
        ],
    )

    assert result.exit_code == 2
    assert output.read_text() == "original content"


def test_invalid_report_extension(tmp_path):
    result = runner.invoke(
        app,
        [
            "audit",
            "--config", str(FIXTURE),
            "--output", str(tmp_path / "report.txt"),
        ],
    )

    assert result.exit_code == 2
