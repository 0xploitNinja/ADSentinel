import json
from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.normalization_models import (
    NormalizationResult,
    ResolutionStatus,
)
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.html_report import generate_html_report
from adsentinel.reporting.json_report import generate_json_report

DOMAIN = "lab.example.com"

WINDOWS_FIXTURE = Path(
    "tests/fixtures/windows_security_policy.inf"
)

LINUX_FIXTURE = Path(
    "tests/fixtures/domain_configuration.json"
)


def run_pipeline(collections):
    normalized = normalize_collections(
        collections,
        domain=DOMAIN,
    )

    configuration = build_normalized_configuration(
        normalized
    )

    assessment = build_engine().run(
        DOMAIN,
        configuration.assessment_data(),
    )

    return normalized, configuration, assessment


def get_finding(assessment, finding_id):
    return next(
        finding
        for finding in assessment.findings
        if finding.finding_id == finding_id
    )


def create_linux_evidence(tmp_path, data):
    source = tmp_path / "synthetic_evidence.json"

    source.write_text(
        json.dumps(data),
        encoding="utf-8",
    )

    return LinuxCollector().collect(
        source,
        domain=DOMAIN,
    )


@pytest.fixture
def windows_collection():
    return WindowsCollector().collect(
        WINDOWS_FIXTURE,
        domain=DOMAIN,
    )


@pytest.fixture
def linux_collection():
    return LinuxCollector().collect(
        LINUX_FIXTURE,
        domain=DOMAIN,
    )


@pytest.fixture
def consistent_pipeline(
    windows_collection,
    linux_collection,
):
    return run_pipeline(
        (windows_collection, linux_collection)
    )


def test_windows_only_pipeline(windows_collection):
    normalized, configuration, assessment = run_pipeline(
        (windows_collection,)
    )

    assert normalized.resolved_count == 9
    assert normalized.unavailable_count == 140
    assert configuration.domain == DOMAIN
    assert assessment.total_checks == 150

    assert get_finding(
        assessment,
        "ADS-PWD-001",
    ).status == Status.PASS


def test_linux_only_pipeline(linux_collection):
    normalized, configuration, assessment = run_pipeline(
        (linux_collection,)
    )

    assert normalized.resolved_count == 4
    assert normalized.unavailable_count == 145
    assert configuration.account_lockout_policy is None

    assert get_finding(
        assessment,
        "ADS-LCK-001",
    ).status == Status.NOT_ASSESSED


def test_consistent_evidence_pipeline(consistent_pipeline):
    normalized, configuration, assessment = consistent_pipeline

    assert normalized.total_fields == 149
    assert normalized.resolved_count == 9
    assert normalized.conflict_count == 0

    assert configuration.password_policy.minimum_password_length == 14
    assert assessment.total_checks == 150
    assert assessment.failed_checks == 0


def test_partial_assessment_remains_incomplete(
    consistent_pipeline,
):
    _, _, assessment = consistent_pipeline

    assert assessment.is_complete is False
    assert assessment.assessment_completeness < 100

    assert any(
        finding.status == Status.NOT_ASSESSED
        for finding in assessment.findings
    )


def test_conflicting_evidence_pipeline(
    windows_collection,
    tmp_path,
):
    conflicting = create_linux_evidence(
        tmp_path,
        {
            "domain": DOMAIN,
            "password_policy": {
                "minimum_password_length": 8,
            },
        },
    )

    normalized, configuration, assessment = run_pipeline(
        (windows_collection, conflicting)
    )

    assert normalized.conflict_count == 1

    assert (
        configuration.password_policy.minimum_password_length
        is None
    )

    finding = get_finding(
        assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.observed_value is None


def test_conflict_does_not_affect_unrelated_controls(
    windows_collection,
    tmp_path,
):
    conflicting = create_linux_evidence(
        tmp_path,
        {
            "domain": DOMAIN,
            "password_policy": {
                "minimum_password_length": 8,
            },
        },
    )

    _, _, assessment = run_pipeline(
        (windows_collection, conflicting)
    )

    assert get_finding(
        assessment,
        "ADS-PWD-002",
    ).status == Status.PASS

    assert get_finding(
        assessment,
        "ADS-PWD-003",
    ).status == Status.PASS


def test_confirmed_noncompliance_pipeline(tmp_path):
    collection = create_linux_evidence(
        tmp_path,
        {
            "domain": DOMAIN,
            "password_policy": {
                "minimum_password_length": 8,
            },
        },
    )

    normalized, _, assessment = run_pipeline(
        (collection,)
    )

    assert normalized.conflict_count == 0

    finding = get_finding(
        assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.FAIL
    assert finding.observed_value == 8


def test_boolean_false_pipeline(tmp_path):
    collection = create_linux_evidence(
        tmp_path,
        {
            "domain": DOMAIN,
            "password_policy": {
                "complexity_enabled": False,
            },
        },
    )

    _, configuration, assessment = run_pipeline(
        (collection,)
    )

    assert configuration.password_policy.complexity_enabled is False

    assert get_finding(
        assessment,
        "ADS-PWD-003",
    ).status == Status.FAIL


def test_empty_evidence_pipeline(tmp_path):
    collection = create_linux_evidence(
        tmp_path,
        {"domain": DOMAIN},
    )

    normalized, _, assessment = run_pipeline(
        (collection,)
    )

    assert normalized.resolved_count == 0
    assert normalized.unavailable_count == 149
    assert assessment.passed_checks == 0
    assert assessment.failed_checks == 0
    assert assessment.security_score is None
    assert assessment.is_complete is False


def test_manual_attestation_without_reference(tmp_path):
    collection = create_linux_evidence(
        tmp_path,
        {
            "domain": DOMAIN,
            "account_governance": {
                "ownership_documented": True,
            },
        },
    )

    _, configuration, assessment = run_pipeline(
        (collection,)
    )

    assert configuration.account_governance.ownership_documented is True

    assert get_finding(
        assessment,
        "ADS-ACC-001",
    ).status == Status.NOT_ASSESSED


def test_evidence_provenance_preserved(
    consistent_pipeline,
    windows_collection,
    linux_collection,
):
    normalized, _, _ = consistent_pipeline

    observation = next(
        observation
        for observation in normalized.observations
        if observation.field_path
        == "password_policy.minimum_password_length"
    )

    assert observation.status == ResolutionStatus.CONSISTENT

    assert {
        evidence.evidence_id
        for evidence in observation.observations
    } == {
        windows_collection.evidence[0].evidence_id,
        linux_collection.evidence[0].evidence_id,
    }


def test_normalization_serialization_pipeline(
    consistent_pipeline,
):
    normalized, configuration, _ = consistent_pipeline

    restored = NormalizationResult.model_validate_json(
        normalized.model_dump_json()
    )

    reconstructed = build_normalized_configuration(
        restored
    )

    assert restored == normalized
    assert reconstructed == configuration


def test_json_reporting_pipeline(consistent_pipeline):
    _, _, assessment = consistent_pipeline

    report = generate_json_report(assessment)

    assert report["domain"] == DOMAIN
    assert report["summary"]["total_controls"] == 150
    assert report["summary"]["is_complete"] is False

    assert report["summary"]["status_counts"]["Not Assessed"] > 0


def test_html_reporting_pipeline(consistent_pipeline):
    _, _, assessment = consistent_pipeline

    report = generate_html_report(assessment)

    assert "ADSentinel" in report
    assert DOMAIN in report
    assert "ADS-PWD-001" in report
    assert "Not Assessed" in report


def test_duplicate_collection_pipeline_rejected(
    linux_collection,
):
    with pytest.raises(
        CollectionError,
        match="Duplicate collection result detected",
    ):
        run_pipeline(
            (linux_collection, linux_collection)
        )


def test_pipeline_source_order_independence(
    windows_collection,
    linux_collection,
):
    _, first_config, first_assessment = run_pipeline(
        (windows_collection, linux_collection)
    )

    _, second_config, second_assessment = run_pipeline(
        (linux_collection, windows_collection)
    )

    assert first_config == second_config

    first_statuses = {
        finding.finding_id: finding.status
        for finding in first_assessment.findings
    }

    second_statuses = {
        finding.finding_id: finding.status
        for finding in second_assessment.findings
    }

    assert first_statuses == second_statuses
