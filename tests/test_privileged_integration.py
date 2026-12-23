import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.baseline_import import (
    BaselineImportError,
    load_baseline,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    PrivilegedAccessBaseline,
    SecurityBaseline,
)
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.json_report import generate_json_report

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def run_assessment(baseline=None):
    config = load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )

    return build_engine(baseline).run(
        config.domain,
        config.assessment_data(),
    )


def test_complete_privileged_assessment():
    result = run_assessment()

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.is_complete is True
    assert result.security_score == 100.0


def test_privileged_control_registration():
    result = run_assessment()

    findings = [
        f for f in result.findings
        if f.finding_id.startswith("ADS-PRV-")
    ]

    assert len(findings) == 7
    assert all(f.status == Status.PASS for f in findings)


def test_unique_catalog_identifiers():
    result = run_assessment()

    assert len({
        f.finding_id for f in result.findings
    }) == 150


def test_privileged_report_summary():
    report = generate_json_report(run_assessment())
    methods = report["summary"]["assessment_methods"]

    assert methods["configuration_review"]["total"] == 23
    assert methods["manual_attestation"]["total"] == 127
    assert methods["manual_attestation"]["passed"] == 127


def test_disabled_privileged_requirement():
    baseline = SecurityBaseline(
        privileged_access=PrivilegedAccessBaseline(
            emergency_access_governed=False
        )
    )

    result = run_assessment(baseline)

    finding = next(
        f for f in result.findings
        if f.finding_id == "ADS-PRV-005"
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert result.applicable_checks == 148
    assert result.is_complete is True


def test_custom_privileged_baseline(tmp_path):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "privileged_access": {
            "emergency_access_governed": False
        }
    }))

    baseline = load_baseline(path)

    assert baseline.privileged_access.emergency_access_governed is False


@pytest.mark.parametrize("value", ["false", 1, None])
def test_invalid_privileged_baseline(tmp_path, value):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "privileged_access": {
            "emergency_access_governed": value
        }
    }))

    with pytest.raises(BaselineImportError):
        load_baseline(path)


def test_missing_privileged_evidence():
    config = load_configuration(
        FIXTURES / "governance_configuration.json"
    )

    result = build_engine().run(
        config.domain,
        config.assessment_data(),
    )

    findings = [
        f for f in result.findings
        if f.finding_id.startswith("ADS-PRV-")
    ]

    assert len(findings) == 7
    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )
    assert result.is_complete is False


def test_complete_privileged_cli():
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
    assert "Passed: 149" in result.output
    assert "Assessment status: Complete" in result.output


def test_missing_privileged_cli():
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "governance_configuration.json"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert "Assessment status: Incomplete" in result.output
