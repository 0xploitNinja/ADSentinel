from pathlib import Path

import pytest

from adsentinel.collectors.baseline_import import (
    BaselineImportError,
    load_baseline,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.registry import build_engine

LEGACY_FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "audit_logging_configuration.json"
)

COMPLETE_FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "expanded_assurance_configuration.json"
)


def test_default_registry():
    engine = build_engine()

    assert len(engine.modules) == 19

    module_ids = {
        module.module_id
        for module in engine.modules
    }

    assert len(module_ids) == 19
    assert "ADS-CS" in module_ids
    assert "ADS-ACL" in module_ids


def test_complete_assessment():
    config = load_configuration(COMPLETE_FIXTURE)

    result = build_engine().run(
        config.domain,
        config.assessment_data(),
    )

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.applicable_checks == 149
    assert result.assessed_checks == 149
    assert result.security_score == 100.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete is True


def test_legacy_assessment():
    config = load_configuration(LEGACY_FIXTURE)

    result = build_engine().run(
        config.domain,
        config.assessment_data(),
    )

    assert result.total_checks == 150
    assert result.passed_checks == 49
    assert result.failed_checks == 0
    assert result.applicable_checks == 149
    assert result.assessed_checks == 49
    assert result.security_score == 100.0
    assert result.assessment_completeness == 32.89
    assert result.is_complete is False

    certificate_findings = [
        finding
        for finding in result.findings
        if finding.finding_id.startswith("ADS-CS-")
    ]

    assert len(certificate_findings) == 15

    assert all(
        finding.status.value == "Not Assessed"
        for finding in certificate_findings
    )

    assert all(
        finding.evidence_reference is None
        for finding in certificate_findings
    )


    acl_findings = [
        finding
        for finding in result.findings
        if finding.finding_id.startswith("ADS-ACL-")
    ]

    assert len(acl_findings) == 12

    assert all(
        finding.status.value == "Not Assessed"
        for finding in acl_findings
    )

    assert all(
        finding.evidence_reference is None
        for finding in acl_findings
    )


def test_incomplete_assessment():
    result = build_engine().run(
        "lab.example.com", {}
    )

    assert result.total_checks == 150
    assert result.passed_checks == 0
    assert result.failed_checks == 0
    assert result.assessed_checks == 0
    assert result.security_score is None
    assert result.assessment_completeness == 0.0
    assert result.is_complete is False

    assert len({
        finding.finding_id
        for finding in result.findings
    }) == 150

    assert all(
        finding.status.value != "Error"
        for finding in result.findings
    )


def test_nested_baseline(tmp_path):
    path = tmp_path / "baseline.json"

    path.write_text(
        '{"password_policy": '
        '{"minimum_password_length": 16}, '
        '"account_lockout_policy": '
        '{"maximum_lockout_threshold": 5}}'
    )

    baseline = load_baseline(path)

    assert baseline.password_policy.minimum_password_length == 16
    assert baseline.account_lockout_policy.maximum_lockout_threshold == 5


def test_legacy_baseline(tmp_path):
    path = tmp_path / "baseline.json"

    path.write_text(
        '{"minimum_password_length": 16}'
    )

    baseline = load_baseline(path)

    assert baseline.password_policy.minimum_password_length == 16


def test_unknown_baseline_field(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text('{"unknown_policy": true}')

    with pytest.raises(BaselineImportError):
        load_baseline(path)


def test_missing_baseline(tmp_path):
    with pytest.raises(BaselineImportError):
        load_baseline(tmp_path / "missing.json")


def test_oversized_baseline(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_bytes(b"x" * (64 * 1024 + 1))

    with pytest.raises(BaselineImportError):
        load_baseline(path)


def test_invalid_baseline_extension(tmp_path):
    with pytest.raises(BaselineImportError):
        load_baseline(tmp_path / "baseline.txt")
