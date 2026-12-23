"""Integration tests for expanded Group Policy assessments."""

from collections import Counter
from pathlib import Path

import pytest

from adsentinel.collectors.applicability_catalog import (
    build_default_applicability,
)
from adsentinel.collectors.applicability_filter import (
    apply_scope_applicability,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    GroupPolicyBaseline,
    SecurityBaseline,
)
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine

FIXTURES = Path(__file__).parent / "fixtures"

GPO_IDS = tuple(
    f"ADS-GPO-{index:03d}"
    for index in range(1, 16)
)

GPO_FIELDS = tuple(GroupPolicyBaseline.model_fields)


@pytest.fixture
def configuration():
    return load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )


@pytest.fixture
def assessment(configuration):
    return build_engine().run(
        configuration.domain,
        configuration.assessment_data(),
    )


def test_engine_inventory():
    engine = build_engine()

    assert len(engine.modules) == 19

    result = engine.run("lab.example.com", {})

    identifiers = [
        finding.finding_id
        for finding in result.findings
    ]

    assert len(identifiers) == 150
    assert len(set(identifiers)) == 150
    assert set(GPO_IDS) <= set(identifiers)

    assert all(
        finding.status != Status.ERROR
        for finding in result.findings
    )


def test_complete_assessment(assessment):
    assert assessment.total_checks == 150
    assert assessment.passed_checks == 149
    assert assessment.failed_checks == 0
    assert assessment.security_score == 100
    assert assessment.assessment_completeness == 100
    assert assessment.is_complete

    counts = Counter(
        finding.status
        for finding in assessment.findings
    )

    assert counts[Status.NOT_APPLICABLE] == 1
    assert counts[Status.NOT_ASSESSED] == 0
    assert counts[Status.ERROR] == 0


def test_legacy_assessment():
    configuration = load_configuration(
        FIXTURES / "certificate_services_configuration.json"
    )

    result = build_engine().run(
        configuration.domain,
        configuration.assessment_data(),
    )

    assert result.total_checks == 150
    assert result.passed_checks == 64
    assert result.failed_checks == 0
    assert result.security_score == 100
    assert result.assessment_completeness == 42.95
    assert not result.is_complete

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts[Status.NOT_ASSESSED] == 85
    assert counts[Status.NOT_APPLICABLE] == 1


def test_assessment_method_distribution(assessment):
    counts = Counter(
        finding.assessment_method
        for finding in assessment.findings
    )

    assert counts["configuration_review"] == 23
    assert counts["manual_attestation"] == 127


@pytest.mark.parametrize("control_id", GPO_IDS)
def test_populated_gpo_evidence(assessment, control_id):
    finding = next(
        finding
        for finding in assessment.findings
        if finding.finding_id == control_id
    )

    index = control_id.rsplit("-", 1)[-1]

    assert finding.status == Status.PASS
    assert finding.observed_value is True
    assert finding.expected_value is True

    assert finding.evidence_reference == (
        f"LAB-GPO-EVIDENCE-{index}"
    )

    assert finding.assessment_method == "manual_attestation"


@pytest.mark.parametrize("field", GPO_FIELDS)
def test_negative_evidence(configuration, field):
    data = configuration.assessment_data()

    data["group_policy"][field] = False

    result = build_engine().run(
        configuration.domain,
        data,
    )

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 1
    assert result.assessment_completeness == 100
    assert result.is_complete

    failures = [
        finding
        for finding in result.findings
        if finding.status == Status.FAIL
    ]

    assert len(failures) == 1
    assert failures[0].finding_id in GPO_IDS

    assert failures[0].evidence_reference == (
        data["group_policy"]["evidence_references"][field]
    )

    assert failures[0].impact
    assert failures[0].remediation


@pytest.mark.parametrize("field", GPO_FIELDS)
def test_missing_evidence(configuration, field):
    data = configuration.assessment_data()

    del data["group_policy"]["evidence_references"][field]

    result = build_engine().run(
        configuration.domain,
        data,
    )

    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert result.security_score == 100
    assert not result.is_complete

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts[Status.NOT_ASSESSED] == 1


@pytest.mark.parametrize("field", GPO_FIELDS)
def test_custom_baseline_exclusion(configuration, field):
    baseline = SecurityBaseline(
        group_policy=GroupPolicyBaseline(
            **{field: False}
        )
    )

    result = build_engine(baseline).run(
        configuration.domain,
        configuration.assessment_data(),
    )

    assert result.total_checks == 150
    assert result.passed_checks == 148
    assert result.failed_checks == 0
    assert result.is_complete

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts[Status.NOT_APPLICABLE] == 2

    excluded = [
        finding
        for finding in result.findings
        if finding.finding_id in GPO_IDS
        and finding.status == Status.NOT_APPLICABLE
    ]

    assert len(excluded) == 1
    assert excluded[0].observed_value is None
    assert excluded[0].expected_value is None
    assert excluded[0].evidence_reference is None


def test_domain_scope_assessment(assessment):
    policy = build_default_applicability(
        tuple(
            finding.finding_id
            for finding in assessment.findings
        )
    )

    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=assessment.domain,
    )

    result = apply_scope_applicability(
        assessment,
        scope,
        policy,
    ).assessment

    assert result.total_checks == 150
    assert result.passed_checks == 136
    assert result.failed_checks == 0
    assert result.is_complete

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts[Status.NOT_APPLICABLE] == 14

    for finding in result.findings:
        if finding.finding_id in GPO_IDS:
            assert finding.status == Status.PASS
            assert finding.observed_value is True
            assert finding.evidence_reference


def test_controller_scope_assessment(assessment):
    policy = build_default_applicability(
        tuple(
            finding.finding_id
            for finding in assessment.findings
        )
    )

    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=assessment.domain,
        controller_id=f"dc01.{assessment.domain}",
    )

    result = apply_scope_applicability(
        assessment,
        scope,
        policy,
    ).assessment

    assert result.total_checks == 150
    assert result.passed_checks == 13
    assert result.failed_checks == 0
    assert result.is_complete

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts[Status.NOT_APPLICABLE] == 137

    for finding in result.findings:
        if finding.finding_id in GPO_IDS:
            assert finding.status == Status.NOT_APPLICABLE
            assert finding.observed_value is None
            assert finding.evidence_reference is None
            assert not finding.impact
            assert not finding.remediation
            assert not finding.verification


def test_scope_filter_preserves_original(assessment):
    original = assessment.model_dump()

    policy = build_default_applicability(
        tuple(
            finding.finding_id
            for finding in assessment.findings
        )
    )

    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=assessment.domain,
        controller_id=f"dc01.{assessment.domain}",
    )

    apply_scope_applicability(
        assessment,
        scope,
        policy,
    )

    assert assessment.model_dump() == original
