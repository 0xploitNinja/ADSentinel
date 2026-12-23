"""Scoped regression tests for Group Policy governance."""

from pathlib import Path

import pytest

from adsentinel.collectors.assessment_orchestrator import (
    assess_scoped_collections,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.baseline import GroupPolicyBaseline
from adsentinel.core.models import Status

DOMAIN = "lab.example.com"

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "expanded_assurance_configuration.json"
)

FIELDS = tuple(GroupPolicyBaseline.model_fields)


def collect():
    return LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )


def domain_scope(collection):
    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=DOMAIN,
        ),
        collection=collection,
    )


def controller_scope(collection, index=1):
    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
            controller_id=f"dc{index:02d}.{DOMAIN}",
        ),
        collection=collection,
    )


def assess(*collections):
    return assess_scoped_collections(
        collections,
        domain=DOMAIN,
    )


def get_finding(scoped_assessment, field):
    index = FIELDS.index(field) + 1

    return next(
        finding
        for finding in scoped_assessment.assessment.findings
        if finding.finding_id == f"ADS-GPO-{index:03d}"
    )


@pytest.mark.parametrize("controller_count", [0, 1, 2])
def test_complete_scoped_assessment(controller_count):
    collections = [domain_scope(collect())]

    for index in range(1, controller_count + 1):
        collections.append(
            controller_scope(collect(), index)
        )

    result = assess(*collections)

    aggregation = result.aggregation

    expected_total = 150 * (controller_count + 1)
    expected_passed = 136 + (13 * controller_count)

    assert aggregation.scope_count == controller_count + 1
    assert aggregation.controller_count == controller_count

    assert aggregation.total_checks == expected_total
    assert aggregation.passed_checks == expected_passed
    assert aggregation.applicable_checks == expected_passed
    assert aggregation.assessed_checks == expected_passed
    assert aggregation.failed_checks == 0

    assert aggregation.status_counts[
        Status.NOT_APPLICABLE.value
    ] == expected_total - expected_passed

    assert aggregation.control_pass_rate == 100
    assert aggregation.assessment_completeness == 100

    assert result.is_complete
    assert result.applicability_version == "0.6.0-draft"
    assert not result.unclassified_controls


@pytest.mark.parametrize("field", FIELDS)
def test_domain_reference_preservation(field):
    collection = collect()

    result = assess(domain_scope(collection))

    finding = get_finding(
        result.aggregation.domain_assessment,
        field,
    )

    assert finding.status == Status.PASS
    assert finding.observed_value is True

    assert finding.evidence_reference == (
        collection.configuration.group_policy
        .evidence_references[field]
    )


@pytest.mark.parametrize("field", FIELDS)
def test_controller_scope_exclusion(field):
    result = assess(
        controller_scope(collect())
    )

    finding = get_finding(
        result.aggregation.controller_assessments[0],
        field,
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None
    assert finding.evidence_reference is None
    assert not finding.impact
    assert not finding.remediation
    assert not finding.verification


@pytest.mark.parametrize("field", FIELDS)
def test_cross_scope_reference_isolation(field):
    domain = collect()
    controller = collect()

    domain.configuration.group_policy.evidence_references.pop(
        field
    )

    result = assess(
        domain_scope(domain),
        controller_scope(controller),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        field,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.aggregation.passed_checks == 148
    assert result.aggregation.applicable_checks == 149
    assert not result.is_complete


@pytest.mark.parametrize("field", FIELDS)
def test_cross_scope_value_isolation(field):
    domain = collect()
    controller = collect()

    setattr(
        controller.configuration.group_policy,
        field,
        False,
    )

    result = assess(
        domain_scope(domain),
        controller_scope(controller),
    )

    assert result.normalization.total_conflicts == 0

    assert get_finding(
        result.aggregation.domain_assessment,
        field,
    ).status == Status.PASS

    assert get_finding(
        result.aggregation.controller_assessments[0],
        field,
    ).status == Status.NOT_APPLICABLE

    assert result.is_complete


@pytest.mark.parametrize("field", FIELDS)
def test_negative_domain_attestation(field):
    collection = collect()

    setattr(
        collection.configuration.group_policy,
        field,
        False,
    )

    result = assess(
        domain_scope(collection)
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        field,
    )

    assert finding.status == Status.FAIL
    assert finding.observed_value is False
    assert finding.evidence_reference
    assert finding.remediation

    assert result.aggregation.passed_checks == 135
    assert result.aggregation.failed_checks == 1
    assert result.is_complete


@pytest.mark.parametrize("field", FIELDS)
def test_same_scope_value_conflict(field):
    first = collect()
    second = collect()

    setattr(
        second.configuration.group_policy,
        field,
        False,
    )

    result = assess(
        domain_scope(first),
        domain_scope(second),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        field,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.normalization.total_conflicts == 1
    assert not result.is_complete


@pytest.mark.parametrize("field", FIELDS)
def test_same_scope_reference_disagreement(field):
    first = collect()
    second = collect()

    second.configuration.group_policy.evidence_references[
        field
    ] = "OTHER-LAB-REFERENCE"

    result = assess(
        domain_scope(first),
        domain_scope(second),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        field,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.normalization.total_conflicts == 0
    assert not result.is_complete


def test_no_duplicate_applicable_gpo_findings():
    result = assess(
        domain_scope(collect()),
        controller_scope(collect(), 1),
        controller_scope(collect(), 2),
    )

    applicable_gpo = [
        finding
        for scoped in result.aggregation.assessments
        for finding in scoped.assessment.findings
        if finding.finding_id.startswith("ADS-GPO-")
        and finding.status != Status.NOT_APPLICABLE
    ]

    assert len(applicable_gpo) == 15

    assert len({
        finding.finding_id
        for finding in applicable_gpo
    }) == 15

    assert all(
        finding.status == Status.PASS
        for finding in applicable_gpo
    )


def test_source_collections_unchanged():
    domain = collect()
    first = collect()
    second = collect()

    collections = (domain, first, second)

    originals = [
        collection.model_dump_json()
        for collection in collections
    ]

    assess(
        domain_scope(domain),
        controller_scope(first, 1),
        controller_scope(second, 2),
    )

    assert [
        collection.model_dump_json()
        for collection in collections
    ] == originals
