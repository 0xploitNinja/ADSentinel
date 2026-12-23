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
from adsentinel.collectors.scoped_collection import (
    ScopedCollection,
)
from adsentinel.core.models import Status

DOMAIN = "lab.example.com"

CONTROLLER = "dc01.lab.example.com"

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "advanced_group_policy_configuration.json"
)

REFERENCE = "LAB-CS-EVIDENCE-001"


@pytest.fixture
def domain_collection():
    return LinuxCollector().collect(
        FIXTURE.parent / "expanded_assurance_configuration.json",
        domain=DOMAIN,
    )


@pytest.fixture
def controller_collection():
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


def controller_scope(
    collection,
    controller=CONTROLLER,
):
    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
            controller_id=controller,
        ),
        collection=collection,
    )


def assess(*collections):
    return assess_scoped_collections(
        collections,
        domain=DOMAIN,
    )


def get_finding(assessment, control_id):
    return next(
        finding
        for finding in assessment.assessment.findings
        if finding.finding_id == control_id
    )


def test_complete_domain_assessment(domain_collection):
    result = assess(
        domain_scope(domain_collection)
    )

    aggregation = result.aggregation

    assert aggregation.scope_count == 1
    assert aggregation.total_checks == 150
    assert aggregation.applicable_checks == 136
    assert aggregation.passed_checks == 136
    assert aggregation.failed_checks == 0
    assert result.is_complete


def test_complete_multi_scope_assessment(
    domain_collection,
    controller_collection,
):
    result = assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
    )

    aggregation = result.aggregation

    assert aggregation.scope_count == 2
    assert aggregation.controller_count == 1
    assert aggregation.total_checks == 300
    assert aggregation.applicable_checks == 149
    assert aggregation.assessed_checks == 149
    assert aggregation.passed_checks == 149
    assert aggregation.failed_checks == 0
    assert result.is_complete

    assert aggregation.status_counts[
        Status.NOT_APPLICABLE.value
    ] == 151


@pytest.mark.parametrize("index", range(1, 16))
def test_certificate_services_reference_preserved(
    domain_collection,
    index,
):
    result = assess(
        domain_scope(domain_collection)
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        f"ADS-CS-{index:03d}",
    )

    assert finding.status == Status.PASS

    assert finding.evidence_reference == (
        f"LAB-CS-EVIDENCE-{index:03d}"
    )


@pytest.mark.parametrize("index", range(1, 16))
def test_certificate_services_controller_exclusion(
    controller_collection,
    index,
):
    result = assess(
        controller_scope(controller_collection)
    )

    finding = get_finding(
        result.aggregation.controller_assessments[0],
        f"ADS-CS-{index:03d}",
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.evidence_reference is None


def test_manual_attestation_preservation(
    domain_collection,
):
    result = assess(
        domain_scope(domain_collection)
    )

    findings = (
        result.aggregation.domain_assessment
        .assessment.findings
    )

    manual = [
        finding
        for finding in findings
        if finding.assessment_method == "manual_attestation"
    ]

    assert len(manual) == 127

    assert all(
        finding.status == Status.PASS
        for finding in manual
    )

    assert all(
        finding.evidence_reference
        for finding in manual
    )


def test_cross_scope_reference_borrowing_prevented(
    domain_collection,
    controller_collection,
):
    domain_collection.configuration.certificate_services.evidence_references.pop(
        "ca_inventory_documented"
    )

    result = assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-CS-001",
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.aggregation.passed_checks == 148
    assert result.aggregation.applicable_checks == 149
    assert not result.is_complete


def test_cross_scope_value_isolation(
    domain_collection,
    controller_collection,
):
    controller_collection.configuration.certificate_services.ca_inventory_documented = False

    result = assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
    )

    assert result.normalization.total_conflicts == 0

    assert get_finding(
        result.aggregation.domain_assessment,
        "ADS-CS-001",
    ).status == Status.PASS

    assert get_finding(
        result.aggregation.controller_assessments[0],
        "ADS-CS-001",
    ).status == Status.NOT_APPLICABLE


def test_negative_domain_attestation_preserved(
    domain_collection,
):
    domain_collection.configuration.certificate_services.ca_inventory_documented = False

    result = assess(
        domain_scope(domain_collection)
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-CS-001",
    )

    assert finding.status == Status.FAIL
    assert finding.evidence_reference == REFERENCE

    assert result.aggregation.failed_checks == 1
    assert result.is_complete


def test_same_scope_conflict_remains_unresolved(
    domain_collection,
    controller_collection,
):
    controller_collection.configuration.certificate_services.ca_inventory_documented = False

    result = assess(
        domain_scope(domain_collection),
        domain_scope(controller_collection),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-CS-001",
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.normalization.total_conflicts == 1
    assert not result.is_complete


def test_same_scope_reference_disagreement(
    domain_collection,
    controller_collection,
):
    controller_collection.configuration.certificate_services.evidence_references[
        "ca_inventory_documented"
    ] = "OTHER-REFERENCE"

    result = assess(
        domain_scope(domain_collection),
        domain_scope(controller_collection),
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-CS-001",
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert result.normalization.total_conflicts == 0
    assert not result.is_complete


def test_controller_scope_applicability(
    domain_collection,
    controller_collection,
):
    result = assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
    )

    assert get_finding(
        result.aggregation.domain_assessment,
        "ADS-AUTH-001",
    ).status == Status.NOT_APPLICABLE

    assert get_finding(
        result.aggregation.controller_assessments[0],
        "ADS-AUTH-001",
    ).status == Status.PASS


def test_multiple_controller_scopes(
    domain_collection,
    controller_collection,
):
    second_controller = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    result = assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
        controller_scope(
            second_controller,
            controller="dc02.lab.example.com",
        ),
    )

    aggregation = result.aggregation

    assert aggregation.scope_count == 3
    assert aggregation.controller_count == 2
    assert aggregation.total_checks == 450
    assert aggregation.applicable_checks == 162
    assert aggregation.passed_checks == 162

    assert aggregation.status_counts[
        Status.NOT_APPLICABLE.value
    ] == 288

    assert result.is_complete


def test_source_collections_remain_unchanged(
    domain_collection,
    controller_collection,
):
    original_domain = domain_collection.model_dump_json()

    original_controller = (
        controller_collection.model_dump_json()
    )

    assess(
        domain_scope(domain_collection),
        controller_scope(controller_collection),
    )

    assert domain_collection.model_dump_json() == (
        original_domain
    )

    assert controller_collection.model_dump_json() == (
        original_controller
    )
