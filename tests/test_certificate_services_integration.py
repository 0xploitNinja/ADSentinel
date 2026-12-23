from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    CertificateServicesBaseline,
    SecurityBaseline,
)
from adsentinel.core.configuration import CertificateServicesPolicy
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.json_report import generate_json_report

FIXTURES = Path(__file__).parent / "fixtures"

FIELDS = tuple(
    field
    for field in CertificateServicesPolicy.model_fields
    if field != "evidence_references"
)


@pytest.fixture
def configuration():
    return load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )


def run_assessment(configuration, baseline=None):
    return build_engine(baseline).run(
        configuration.domain,
        configuration.assessment_data(),
    )


def certificate_findings(result):
    return [
        finding
        for finding in result.findings
        if finding.finding_id.startswith("ADS-CS-")
    ]


def test_engine_module_registration():
    engine = build_engine()

    assert len(engine.modules) == 19

    assert sum(
        module.module_id == "ADS-CS"
        for module in engine.modules
    ) == 1


def test_complete_assessment(configuration):
    result = run_assessment(configuration)

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.assessed_checks == 149
    assert result.applicable_checks == 149
    assert result.security_score == 100.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete is True


def test_certificate_services_findings(configuration):
    result = run_assessment(configuration)

    findings = certificate_findings(result)

    assert len(findings) == 15

    assert all(
        finding.status == Status.PASS
        for finding in findings
    )


def test_unique_control_identifiers(configuration):
    result = run_assessment(configuration)

    assert len({
        finding.finding_id
        for finding in result.findings
    }) == 150


def test_legacy_configuration_remains_supported():
    configuration = load_configuration(
        FIXTURES / "audit_logging_configuration.json"
    )

    result = run_assessment(configuration)

    assert result.total_checks == 150
    assert result.passed_checks == 49
    assert result.failed_checks == 0
    assert result.security_score == 100.0
    assert result.assessment_completeness == 32.89
    assert result.is_complete is False

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in certificate_findings(result)
    )


@pytest.mark.parametrize("field", FIELDS)
def test_failed_attestation(configuration, field):
    data = configuration.assessment_data()

    data["certificate_services"][field] = False

    result = build_engine().run(
        configuration.domain,
        data,
    )

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 1
    assert result.security_score == 99.33
    assert result.assessment_completeness == 100.0
    assert result.is_complete is True

    failures = [
        finding
        for finding in certificate_findings(result)
        if finding.status == Status.FAIL
    ]

    assert len(failures) == 1
    assert failures[0].remediation
    assert failures[0].evidence_reference


@pytest.mark.parametrize("field", FIELDS)
def test_missing_evidence(configuration, field):
    data = configuration.assessment_data()

    del data["certificate_services"][
        "evidence_references"
    ][field]

    result = build_engine().run(
        configuration.domain,
        data,
    )

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert result.security_score == 100.0
    assert result.assessment_completeness == 99.33
    assert result.is_complete is False

    assert sum(
        finding.status == Status.NOT_ASSESSED
        for finding in certificate_findings(result)
    ) == 1


@pytest.mark.parametrize("field", FIELDS)
def test_custom_baseline_exclusion(configuration, field):
    baseline = SecurityBaseline(
        certificate_services=CertificateServicesBaseline(
            **{field: False}
        )
    )

    result = run_assessment(configuration, baseline)

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert result.applicable_checks == 148
    assert result.security_score == 100.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete is True

    assert sum(
        finding.status == Status.NOT_APPLICABLE
        for finding in certificate_findings(result)
    ) == 1


def test_complete_certificate_services_exclusion(configuration):
    baseline = SecurityBaseline(
        certificate_services=CertificateServicesBaseline(
            **dict.fromkeys(FIELDS, False)
        )
    )

    result = run_assessment(configuration, baseline)

    assert result.total_checks == 150
    assert result.passed_checks == 134
    assert result.applicable_checks == 134
    assert result.is_complete is True

    assert all(
        finding.status == Status.NOT_APPLICABLE
        for finding in certificate_findings(result)
    )


def test_json_report_summary(configuration):
    result = run_assessment(configuration)

    report = generate_json_report(result)

    summary = report["summary"]

    assert summary["total_controls"] == 150
    assert summary["passed"] == 149
    assert summary["failed"] == 0
    assert summary["control_pass_rate"] == 100.0
    assert summary["assessment_completeness"] == 100.0
    assert summary["is_complete"] is True


def test_json_report_assessment_methods(configuration):
    result = run_assessment(configuration)

    report = generate_json_report(result)

    methods = report["summary"]["assessment_methods"]

    assert methods["configuration_review"]["total"] == 23
    assert methods["configuration_review"]["passed"] == 22

    assert methods["manual_attestation"]["total"] == 127
    assert methods["manual_attestation"]["passed"] == 127


def test_json_report_evidence_traceability(configuration):
    result = run_assessment(configuration)

    report = generate_json_report(result)

    findings = [
        finding
        for finding in report["findings"]
        if finding["finding_id"].startswith("ADS-CS-")
    ]

    assert len(findings) == 15

    for index, finding in enumerate(findings, start=1):
        assert finding["assessment_method"] == (
            "manual_attestation"
        )

        assert finding["evidence_reference"] == (
            f"LAB-CS-EVIDENCE-{index:03d}"
        )


def test_existing_controls_preserved():
    legacy = load_configuration(
        FIXTURES / "audit_logging_configuration.json"
    )

    configuration = load_configuration(
        FIXTURES / "certificate_services_configuration.json"
    )

    legacy_result = run_assessment(legacy)
    expanded_result = run_assessment(configuration)

    def existing_findings(result):
        return {
            finding.finding_id: finding.model_dump(
                exclude={"timestamp"}
            )
            for finding in result.findings
            if not finding.finding_id.startswith("ADS-CS-")
        }

    assert len(existing_findings(legacy_result)) == 135

    assert existing_findings(legacy_result) == (
        existing_findings(expanded_result)
    )
