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
    AuditLoggingBaseline,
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


def test_complete_audit_logging_assessment():
    result = run_assessment()

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.is_complete is True
    assert result.security_score == 100.0


def test_audit_logging_registration():
    result = run_assessment()

    findings = [
        f for f in result.findings
        if f.finding_id.startswith("ADS-LOG-")
    ]

    assert len(findings) == 4
    assert all(f.status == Status.PASS for f in findings)


def test_final_catalog_identifiers():
    result = run_assessment()

    assert len({
        f.finding_id for f in result.findings
    }) == 150


def test_final_module_count():
    assert len(build_engine().modules) == 19


def test_audit_logging_report_summary():
    report = generate_json_report(run_assessment())

    methods = report["summary"]["assessment_methods"]

    assert methods["configuration_review"]["total"] == 23
    assert methods["configuration_review"]["passed"] == 22
    assert methods["manual_attestation"]["total"] == 127
    assert methods["manual_attestation"]["passed"] == 127


def test_disabled_monitoring_requirement():
    baseline = SecurityBaseline(
        audit_logging=AuditLoggingBaseline(
            security_monitoring_reviewed=False
        )
    )

    result = run_assessment(baseline)

    finding = next(
        f for f in result.findings
        if f.finding_id == "ADS-LOG-004"
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert result.applicable_checks == 148
    assert result.is_complete is True


def test_custom_retention_baseline_import(tmp_path):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "audit_logging": {
            "minimum_security_log_retention_days": 365
        }
    }))

    baseline = load_baseline(path)

    assert (
        baseline.audit_logging.minimum_security_log_retention_days
        == 365
    )


@pytest.mark.parametrize("value", ["90", True, 0, -1])
def test_invalid_retention_baseline(tmp_path, value):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "audit_logging": {
            "minimum_security_log_retention_days": value
        }
    }))

    with pytest.raises(BaselineImportError):
        load_baseline(path)


def test_missing_audit_logging_configuration():
    config = load_configuration(
        FIXTURES / "group_policy_configuration.json"
    )

    result = build_engine().run(
        config.domain,
        config.assessment_data(),
    )

    findings = [
        f for f in result.findings
        if f.finding_id.startswith("ADS-LOG-")
    ]

    assert len(findings) == 4
    assert all(
        f.status == Status.NOT_ASSESSED
        for f in findings
    )

    assert result.is_complete is False
    assert result.assessment_completeness == 30.2


def test_complete_audit_logging_cli():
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


def test_missing_audit_logging_cli():
    result = runner.invoke(
        app,
        [
            "audit",
            "--config",
            str(FIXTURES / "group_policy_configuration.json"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3
    assert "Assessment status: Incomplete" in result.output


def test_missing_monitoring_evidence():
    config = load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )

    data = config.assessment_data()

    del data["audit_logging"]["evidence_references"][
        "security_monitoring_reviewed"
    ]

    result = build_engine().run(config.domain, data)

    finding = next(
        f for f in result.findings
        if f.finding_id == "ADS-LOG-004"
    )

    assert finding.status == Status.NOT_ASSESSED
    assert result.is_complete is False
    assert result.assessment_completeness == 99.33


def test_failed_retention_control():
    baseline = SecurityBaseline(
        audit_logging=AuditLoggingBaseline(
            minimum_security_log_retention_days=365
        )
    )

    result = run_assessment(baseline)

    finding = next(
        f for f in result.findings
        if f.finding_id == "ADS-LOG-003"
    )

    assert finding.status == Status.FAIL
    assert result.failed_checks == 1
    assert result.is_complete is True
    assert result.security_score == 99.33
