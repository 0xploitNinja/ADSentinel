from collections import Counter
from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    AccessControlBaseline,
    SecurityBaseline,
)
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.json_report import generate_json_report

FIXTURES = Path(__file__).parent / "fixtures"

FIELDS = tuple(AccessControlBaseline.model_fields)

CONTROL_IDS = tuple(
    f"ADS-ACL-{number:03d}"
    for number in range(1, 13)
)

CONTROLS = tuple(zip(CONTROL_IDS, FIELDS, strict=True))


@pytest.fixture
def configuration():
    return load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    ).assessment_data()


def run_assessment(configuration, baseline=None):
    return build_engine(baseline).run(
        "lab.example.com",
        configuration,
    )


def acl_findings(result):
    return [
        finding
        for finding in result.findings
        if finding.finding_id.startswith("ADS-ACL-")
    ]


def get_finding(result, control_id):
    return next(
        finding
        for finding in result.findings
        if finding.finding_id == control_id
    )


def test_engine_module_inventory():
    engine = build_engine()

    ids = [
        module.module_id
        for module in engine.modules
    ]

    assert len(ids) == 19
    assert len(set(ids)) == 19
    assert "ADS-ACL" in ids


def test_engine_control_inventory():
    result = run_assessment({})

    ids = [
        finding.finding_id
        for finding in result.findings
    ]

    assert len(ids) == 150
    assert len(set(ids)) == 150
    assert set(CONTROL_IDS) <= set(ids)


def test_complete_assessment(configuration):
    result = run_assessment(configuration)

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.security_score == 100.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete


def test_status_distribution(configuration):
    result = run_assessment(configuration)

    assert Counter(
        finding.status
        for finding in result.findings
    ) == {
        Status.PASS: 149,
        Status.NOT_APPLICABLE: 1,
    }


def test_assessment_methods(configuration):
    result = run_assessment(configuration)

    assert Counter(
        finding.assessment_method
        for finding in result.findings
    ) == {
        "configuration_review": 23,
        "manual_attestation": 127,
    }


def test_acl_category(configuration):
    result = run_assessment(configuration)

    findings = acl_findings(result)

    assert len(findings) == 12

    assert all(
        finding.category == "Access Control Security"
        for finding in findings
    )


def test_missing_acl_configuration(configuration):
    configuration.pop("access_control")

    result = run_assessment(configuration)

    assert result.total_checks == 150
    assert result.passed_checks == 137
    assert result.assessment_completeness == 91.95
    assert not result.is_complete

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in acl_findings(result)
    )


def test_missing_acl_evidence(configuration):
    configuration["access_control"].pop(
        "evidence_references"
    )

    result = run_assessment(configuration)

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in acl_findings(result)
    )

    assert not result.is_complete


def test_legacy_gpo_fixture():
    configuration = load_configuration(
        FIXTURES / "advanced_group_policy_configuration.json"
    )

    result = run_assessment(
        configuration.assessment_data()
    )

    assert result.total_checks == 150
    assert result.passed_checks == 74
    assert result.failed_checks == 0
    assert not result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_individual_control_failure(
    configuration,
    control_id,
    field,
):
    configuration["access_control"][field] = False

    result = run_assessment(configuration)

    finding = get_finding(result, control_id)

    assert finding.status == Status.FAIL
    assert finding.remediation
    assert finding.impact

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 1
    assert result.security_score == pytest.approx(
        148 / 149 * 100,
        abs=0.01,
    )

    assert result.assessment_completeness == 100.0
    assert result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_individual_missing_attestation(
    configuration,
    control_id,
    field,
):
    configuration["access_control"].pop(field)

    result = run_assessment(configuration)

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_ASSESSED
    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert not result.is_complete

    assert result.assessment_completeness == pytest.approx(
        148 / 149 * 100,
        abs=0.01,
    )


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_individual_missing_evidence(
    configuration,
    control_id,
    field,
):
    configuration["access_control"][
        "evidence_references"
    ].pop(field)

    result = run_assessment(configuration)

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None
    assert not result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_custom_baseline_requirement(
    configuration,
    control_id,
    field,
):
    baseline = SecurityBaseline(
        access_control=AccessControlBaseline(
            **{field: False}
        )
    )

    result = run_assessment(
        configuration,
        baseline,
    )

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None
    assert finding.expected_value is None
    assert finding.evidence_reference is None

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_evidence_reference_preservation(
    configuration,
    control_id,
    field,
):
    result = run_assessment(configuration)

    finding = get_finding(result, control_id)

    expected = configuration["access_control"][
        "evidence_references"
    ][field]

    assert finding.evidence_reference == expected


def test_all_acl_requirements_disabled(configuration):
    baseline = SecurityBaseline(
        access_control=AccessControlBaseline(
            **dict.fromkeys(FIELDS, False)
        )
    )

    result = run_assessment(
        configuration,
        baseline,
    )

    assert all(
        finding.status == Status.NOT_APPLICABLE
        for finding in acl_findings(result)
    )

    assert result.passed_checks == 137
    assert result.failed_checks == 0
    assert result.is_complete


def test_acl_failure_does_not_affect_other_modules(
    configuration,
):
    original = run_assessment(configuration)

    for field in FIELDS:
        configuration["access_control"][field] = False

    updated = run_assessment(configuration)

    original_statuses = {
        finding.finding_id: finding.status
        for finding in original.findings
        if not finding.finding_id.startswith("ADS-ACL-")
    }

    updated_statuses = {
        finding.finding_id: finding.status
        for finding in updated.findings
        if not finding.finding_id.startswith("ADS-ACL-")
    }

    assert original_statuses == updated_statuses
    assert updated.failed_checks == 12
    assert updated.passed_checks == 137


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


def test_json_report_acl_findings(configuration):
    result = run_assessment(configuration)

    report = generate_json_report(result)

    findings = [
        finding
        for finding in report["findings"]
        if finding["finding_id"].startswith("ADS-ACL-")
    ]

    assert len(findings) == 12

    for index, finding in enumerate(findings, 1):
        assert finding["status"] == Status.PASS.value

        assert finding["assessment_method"] == (
            "manual_attestation"
        )

        assert finding["evidence_reference"] == (
            f"LAB-ACL-EVIDENCE-{index:03d}"
        )


def test_json_report_failed_acl_control(configuration):
    configuration["access_control"][
        "permission_baseline_documented"
    ] = False

    result = run_assessment(configuration)

    report = generate_json_report(result)

    finding = next(
        finding
        for finding in report["findings"]
        if finding["finding_id"] == "ADS-ACL-002"
    )

    assert finding["status"] == Status.FAIL.value
    assert finding["impact"]
    assert finding["remediation"]
    assert finding["verification"]
