from dataclasses import replace
from pathlib import Path

import pytest

from adsentinel.collectors.assessment_aggregation import (
    AggregatedAssessment,
    ScopedAssessment,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.manifest import (
    load_collection_manifest,
)
from adsentinel.collectors.manifest_executor import (
    execute_manifest,
)
from adsentinel.compliance.aggregation import (
    summarize_scoped_compliance,
)
from adsentinel.core.models import Status

EXPECTED_COVERAGE = {
    "NIST SP 800-53 Rev. 5": 150,
    "ISO/IEC 27001:2022": 87,
    "PCI DSS v4.0.1": 52,
    "SOC 2 Type II": 53,
}

EXPECTED_REFERENCES = {
    "NIST SP 800-53 Rev. 5": 44,
    "ISO/IEC 27001:2022": 17,
    "PCI DSS v4.0.1": 27,
    "SOC 2 Type II": 10,
}


@pytest.fixture
def aggregation():
    manifest = load_collection_manifest(
        Path("examples/collection_manifest.json")
    )

    return execute_manifest(manifest).aggregation


@pytest.fixture
def summary(aggregation):
    return summarize_scoped_compliance(aggregation)


def test_catalog_version(summary):
    assert summary["catalog_version"] == "1.0.0-draft"


def test_scope_count(summary):
    assert summary["assessment_scopes"] == 1


def test_unique_control_inventory(summary):
    assert summary["unique_controls"] == 150
    assert summary["unique_mapped_controls"] == 150
    assert summary["unique_unmapped_controls"] == 0
    assert summary["mapping_coverage"] == 100.0


def test_supported_frameworks(summary):
    assert set(summary["frameworks"]) == set(
        EXPECTED_COVERAGE
    )


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_COVERAGE.items()),
)
def test_framework_unique_controls(
    summary,
    framework,
    expected,
):
    data = summary["frameworks"][framework]

    assert data["unique_mapped_controls"] == expected


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_REFERENCES.items()),
)
def test_unique_framework_references(
    summary,
    framework,
    expected,
):
    data = summary["frameworks"][framework]

    assert data["unique_framework_references"] == expected


@pytest.mark.parametrize(
    "framework",
    list(EXPECTED_COVERAGE),
)
def test_status_accounting(summary, framework):
    data = summary["frameworks"][framework]
    statuses = data["status_counts"]

    assert sum(statuses.values()) == (
        data["mapped_control_instances"]
    )

    assert data["applicable_control_instances"] == (
        data["mapped_control_instances"]
        - statuses["Not Applicable"]
    )

    assert data["assessed_control_instances"] == (
        statuses["Pass"] + statuses["Fail"]
    )


def test_empty_aggregation():
    aggregation = AggregatedAssessment(
        domain="lab.example.com",
        assessments=(),
    )

    summary = summarize_scoped_compliance(aggregation)

    assert summary["catalog_version"] is None
    assert summary["assessment_scopes"] == 0
    assert summary["unique_controls"] == 0
    assert summary["unique_mapped_controls"] == 0
    assert summary["mapping_coverage"] is None
    assert summary["frameworks"] == {}


def test_missing_catalog_metadata(aggregation):
    scoped = aggregation.assessments[0]

    assessment = scoped.assessment.model_copy(deep=True)
    assessment.compliance_summary = {}

    modified = replace(
        aggregation,
        assessments=(
            ScopedAssessment(
                scope=scoped.scope,
                assessment=assessment,
            ),
        ),
    )

    summary = summarize_scoped_compliance(modified)

    assert summary["catalog_version"] is None
    assert summary["unique_mapped_controls"] == 150


def test_unmapped_assessment(aggregation):
    scoped = aggregation.assessments[0]

    assessment = scoped.assessment.model_copy(deep=True)

    for finding in assessment.findings:
        finding.compliance = []

    modified = replace(
        aggregation,
        assessments=(
            ScopedAssessment(
                scope=scoped.scope,
                assessment=assessment,
            ),
        ),
    )

    summary = summarize_scoped_compliance(modified)

    assert summary["unique_controls"] == 150
    assert summary["unique_mapped_controls"] == 0
    assert summary["unique_unmapped_controls"] == 150
    assert summary["mapping_coverage"] == 0.0
    assert summary["frameworks"] == {}


def test_multiple_scope_deduplication(aggregation):
    original = aggregation.assessments[0]

    additional = ScopedAssessment(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=aggregation.domain,
            controller_id=f"dc01.{aggregation.domain}",
        ),
        assessment=original.assessment.model_copy(
            deep=True
        ),
    )

    combined = replace(
        aggregation,
        assessments=(original, additional),
    )

    summary = summarize_scoped_compliance(combined)

    assert summary["assessment_scopes"] == 2
    assert summary["unique_controls"] == 150
    assert summary["unique_mapped_controls"] == 150

    for framework, count in EXPECTED_COVERAGE.items():
        data = summary["frameworks"][framework]

        assert data["unique_mapped_controls"] == count

        assert data["mapped_control_instances"] == (
            count * 2
        )

        assert data["unique_framework_references"] == (
            EXPECTED_REFERENCES[framework]
        )


def test_inconsistent_catalog_versions(aggregation):
    original = aggregation.assessments[0]

    assessment = original.assessment.model_copy(deep=True)

    assessment.compliance_summary[
        "catalog_version"
    ] = "different-version"

    additional = ScopedAssessment(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=aggregation.domain,
            controller_id=f"dc01.{aggregation.domain}",
        ),
        assessment=assessment,
    )

    combined = replace(
        aggregation,
        assessments=(original, additional),
    )

    with pytest.raises(
        ValueError,
        match="Inconsistent compliance catalog versions",
    ):
        summarize_scoped_compliance(combined)


@pytest.mark.parametrize(
    "status",
    list(Status),
)
def test_framework_status_distribution(
    aggregation,
    status,
):
    original = aggregation.assessments[0]

    assessment = original.assessment.model_copy(deep=True)

    for finding in assessment.findings:
        finding.status = status

    modified = replace(
        aggregation,
        assessments=(
            ScopedAssessment(
                scope=original.scope,
                assessment=assessment,
            ),
        ),
    )

    summary = summarize_scoped_compliance(modified)

    for framework, count in EXPECTED_COVERAGE.items():
        data = summary["frameworks"][framework]

        assert data["status_counts"][status.value] == count

        assert sum(data["status_counts"].values()) == count

        if status == Status.PASS:
            assert data["control_pass_rate"] == 100.0

        elif status == Status.FAIL:
            assert data["control_pass_rate"] == 0.0

        else:
            assert data["control_pass_rate"] is None

        if status == Status.NOT_APPLICABLE:
            assert data["assessment_completeness"] is None

        elif status in (Status.PASS, Status.FAIL):
            assert data["assessment_completeness"] == 100.0

        else:
            assert data["assessment_completeness"] == 0.0


def test_aggregation_preserves_assessment(aggregation):
    before = [
        scoped.assessment.model_dump()
        for scoped in aggregation.assessments
    ]

    summarize_scoped_compliance(aggregation)

    after = [
        scoped.assessment.model_dump()
        for scoped in aggregation.assessments
    ]

    assert before == after


def test_compliance_disclaimer(summary):
    assert "do not establish regulatory compliance" in (
        summary["interpretation"]
    )
