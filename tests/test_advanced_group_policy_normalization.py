"""Regression tests for expanded Group Policy evidence normalization."""

from pathlib import Path

import pytest

from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
)
from adsentinel.collectors.field_inventory import (
    get_configuration_inventory,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.normalization_models import (
    ResolutionStatus,
)
from adsentinel.collectors.observation_extractor import (
    extract_observations,
)
from adsentinel.core.baseline import GroupPolicyBaseline
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine

DOMAIN = "lab.example.com"

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "advanced_group_policy_configuration.json"
)

FIELDS = tuple(GroupPolicyBaseline.model_fields)


@pytest.fixture
def collection():
    return LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )


def reconstruct(*collections):
    normalized = normalize_collections(
        collections,
        domain=DOMAIN,
    )

    return build_normalized_configuration(normalized)


def get_finding(configuration, field):
    index = FIELDS.index(field) + 1

    result = build_engine().run(
        DOMAIN,
        configuration.assessment_data(),
    )

    return next(
        finding
        for finding in result.findings
        if finding.finding_id == f"ADS-GPO-{index:03d}"
    )


def test_configuration_inventory():
    inventory = get_configuration_inventory()

    assert len(inventory) == 149
    assert len(set(inventory)) == 149

    gpo_fields = {
        field
        for field in inventory
        if field.startswith("group_policy.")
    }

    assert gpo_fields == {
        f"group_policy.{field}"
        for field in FIELDS
    }


@pytest.mark.parametrize("field", FIELDS)
def test_observation_provenance(collection, field):
    observation = next(
        observation
        for observation in extract_observations(collection)
        if observation.field_path == f"group_policy.{field}"
    )

    assert observation.value is True

    assert observation.evidence_reference == (
        collection.configuration.group_policy
        .evidence_references[field]
    )

    assert observation.collection_id == collection.collection_id

    assert observation.evidence_id == (
        collection.evidence[0].evidence_id
    )

    assert observation.collector_id == collection.collector_id


@pytest.mark.parametrize("field", FIELDS)
def test_reference_preservation(collection, field):
    restored = reconstruct(collection)

    assert getattr(restored.group_policy, field) is True

    assert restored.group_policy.evidence_references[field] == (
        collection.configuration.group_policy
        .evidence_references[field]
    )

    finding = get_finding(restored, field)

    assert finding.status == Status.PASS
    assert finding.evidence_reference


@pytest.mark.parametrize("field", FIELDS)
def test_negative_attestation(collection, field):
    setattr(
        collection.configuration.group_policy,
        field,
        False,
    )

    finding = get_finding(
        reconstruct(collection),
        field,
    )

    assert finding.status == Status.FAIL
    assert finding.observed_value is False
    assert finding.evidence_reference


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("reference", [None, "", "   "])
def test_missing_reference(collection, field, reference):
    references = (
        collection.configuration.group_policy.evidence_references
    )

    if reference is None:
        references.pop(field)
    else:
        references[field] = reference

    finding = get_finding(
        reconstruct(collection),
        field,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("field", FIELDS)
def test_orphan_reference(collection, field):
    setattr(
        collection.configuration.group_policy,
        field,
        None,
    )

    observations = extract_observations(collection)

    assert not any(
        observation.field_path == f"group_policy.{field}"
        for observation in observations
    )

    restored = reconstruct(collection)

    assert field not in restored.group_policy.evidence_references

    finding = get_finding(restored, field)

    assert finding.status == Status.NOT_ASSESSED


@pytest.mark.parametrize("field", FIELDS)
def test_conflicting_values(collection, field):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    setattr(
        second.configuration.group_policy,
        field,
        False,
    )

    normalized = normalize_collections(
        (collection, second),
        domain=DOMAIN,
    )

    observation = next(
        item
        for item in normalized.observations
        if item.field_path == f"group_policy.{field}"
    )

    assert observation.status == ResolutionStatus.CONFLICT
    assert observation.resolved_value is None
    assert normalized.conflict_count == 1

    restored = build_normalized_configuration(normalized)

    finding = get_finding(restored, field)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("field", FIELDS)
def test_reference_disagreement(collection, field):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    second.configuration.group_policy.evidence_references[
        field
    ] = "OTHER-LAB-REFERENCE"

    normalized = normalize_collections(
        (collection, second),
        domain=DOMAIN,
    )

    assert normalized.conflict_count == 0

    restored = build_normalized_configuration(normalized)

    assert getattr(restored.group_policy, field) is True

    finding = get_finding(restored, field)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("field", FIELDS)
def test_consistent_evidence(collection, field):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    normalized = normalize_collections(
        (collection, second),
        domain=DOMAIN,
    )

    observation = next(
        item
        for item in normalized.observations
        if item.field_path == f"group_policy.{field}"
    )

    assert observation.status == ResolutionStatus.CONSISTENT
    assert observation.resolved_value is True
    assert len(observation.observations) == 2

    restored = build_normalized_configuration(normalized)

    finding = get_finding(restored, field)

    assert finding.status == Status.PASS

    assert finding.evidence_reference == (
        collection.configuration.group_policy
        .evidence_references[field]
    )


def test_complete_configuration_roundtrip(collection):
    restored = reconstruct(collection)

    assert restored.assessment_data() == (
        collection.configuration.assessment_data()
    )


def test_complete_normalized_assessment():
    collection = LinuxCollector().collect(
        FIXTURE.parent / "expanded_assurance_configuration.json",
        domain=DOMAIN,
    )

    restored = reconstruct(collection)

    result = build_engine().run(
        DOMAIN,
        restored.assessment_data(),
    )

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.assessment_completeness == 100
    assert result.is_complete


def test_source_collection_unchanged(collection):
    original = collection.model_dump_json()

    reconstruct(collection)

    assert collection.model_dump_json() == original
