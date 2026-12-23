from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
    resolve_evidence_reference,
    resolve_field,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
)
from adsentinel.collectors.observation_extractor import (
    extract_observations,
)
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine

DOMAIN = "lab.example.com"

FIELD = "certificate_services.ca_inventory_documented"

REFERENCE = "LAB-CS-EVIDENCE-001"

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "advanced_group_policy_configuration.json"
)


@pytest.fixture
def collection():
    return LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )


def make_observation(index, value=True, reference=None):
    return EvidenceObservation(
        field_path=FIELD,
        value=value,
        evidence_id=f"LAB-EVIDENCE-{index}",
        collection_id=f"LAB-COLLECTION-{index}",
        collector_id="ADS-COL-LNX",
        evidence_reference=reference,
    )


def get_observation(collection):
    return next(
        observation
        for observation in extract_observations(collection)
        if observation.field_path == FIELD
    )


def reconstruct(*collections):
    normalized = normalize_collections(
        collections,
        domain=DOMAIN,
    )

    return build_normalized_configuration(normalized)


def assess(configuration):
    return build_engine().run(
        DOMAIN,
        configuration.assessment_data(),
    )


def get_finding(configuration):
    return next(
        finding
        for finding in assess(configuration).findings
        if finding.finding_id == "ADS-CS-001"
    )


def test_legacy_observation_compatibility():
    observation = EvidenceObservation(
        field_path=FIELD,
        value=True,
        evidence_id="LAB-EVIDENCE-001",
        collection_id="LAB-COLLECTION-001",
        collector_id="ADS-COL-LNX",
    )

    assert observation.evidence_reference is None


def test_reference_serialization():
    observation = make_observation(
        1,
        reference=REFERENCE,
    )

    restored = EvidenceObservation.model_validate_json(
        observation.model_dump_json()
    )

    assert restored == observation


@pytest.mark.parametrize(
    "reference",
    [123, True, [], {}, "", "x" * 1001],
)
def test_invalid_reference_model_values(reference):
    with pytest.raises(ValidationError):
        make_observation(
            1,
            reference=reference,
        )


def test_observation_immutability():
    observation = make_observation(
        1,
        reference=REFERENCE,
    )

    with pytest.raises(ValidationError):
        observation.evidence_reference = "MODIFIED"


@pytest.mark.parametrize(
    "values,references,expected",
    [
        ((True,), (REFERENCE,), REFERENCE),
        ((False,), (REFERENCE,), REFERENCE),
        ((True,), (None,), None),
        ((True,), ("   ",), None),
        (
            (True, True),
            (REFERENCE, REFERENCE),
            REFERENCE,
        ),
        (
            (False, False),
            (REFERENCE, REFERENCE),
            REFERENCE,
        ),
        (
            (True, True),
            (REFERENCE, "OTHER-REFERENCE"),
            None,
        ),
        (
            (True, True),
            (REFERENCE, None),
            None,
        ),
        (
            (True, False),
            (REFERENCE, REFERENCE),
            None,
        ),
        ((), (), None),
    ],
)
def test_reference_resolution(
    values,
    references,
    expected,
):
    observations = tuple(
        make_observation(index, value, reference)
        for index, (value, reference) in enumerate(
            zip(values, references, strict=True),
            start=1,
        )
    )

    resolved = resolve_field(
        FIELD,
        observations,
    )

    assert resolve_evidence_reference(
        resolved
    ) == expected


def test_inconsistent_normalized_state_rejected():
    resolved = resolve_field(
        FIELD,
        (
            make_observation(
                1,
                reference=REFERENCE,
            ),
        ),
    )

    modified = resolved.model_copy(
        update={"resolved_value": False}
    )

    with pytest.raises(CollectionError):
        resolve_evidence_reference(modified)


def test_extracted_reference_provenance(collection):
    observation = get_observation(collection)

    assert observation.evidence_reference == REFERENCE

    assert observation.collection_id == (
        collection.collection_id
    )

    assert observation.evidence_id == (
        collection.evidence[0].evidence_id
    )

    assert observation.collector_id == (
        collection.collector_id
    )


@pytest.mark.parametrize("reference", [None, "", "   "])
def test_missing_or_blank_reference(collection, reference):
    policy = collection.configuration.certificate_services

    field = "ca_inventory_documented"

    if reference is None:
        policy.evidence_references.pop(field)
    else:
        policy.evidence_references[field] = reference

    observation = get_observation(collection)

    assert observation.evidence_reference is None


def test_oversized_reference_rejected(collection):
    policy = collection.configuration.certificate_services

    policy.evidence_references[
        "ca_inventory_documented"
    ] = "x" * 1001

    with pytest.raises(CollectionError):
        extract_observations(collection)


def test_orphan_reference_excluded(collection):
    policy = collection.configuration.certificate_services

    policy.ca_inventory_documented = None

    assert not any(
        observation.field_path == FIELD
        for observation in extract_observations(collection)
    )


def test_reference_not_borrowed_from_another_field(collection):
    policy = collection.configuration.certificate_services

    policy.evidence_references.pop(
        "ca_inventory_documented"
    )

    assert get_observation(
        collection
    ).evidence_reference is None


def test_complete_configuration_roundtrip(collection):
    reconstructed = reconstruct(collection)

    assert reconstructed.assessment_data() == (
        collection.configuration.assessment_data()
    )


@pytest.mark.parametrize(
    "section",
    [
        "account_governance",
        "privileged_access",
        "service_accounts",
        "domain_controller",
        "group_policy",
        "audit_logging",
        "certificate_services",
    ],
)
def test_governance_reference_preservation(
    collection,
    section,
):
    reconstructed = reconstruct(collection)

    original = getattr(
        collection.configuration,
        section,
    )

    restored = getattr(
        reconstructed,
        section,
    )

    assert restored.evidence_references == (
        original.evidence_references
    )


def test_complete_assessment_after_normalization():
    collection = LinuxCollector().collect(
        FIXTURE.parent / "expanded_assurance_configuration.json",
        domain=DOMAIN,
    )

    result = assess(reconstruct(collection))

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.failed_checks == 0
    assert result.is_complete

    manual = [
        finding
        for finding in result.findings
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


def test_negative_attestation_preserved(collection):
    collection.configuration.certificate_services.ca_inventory_documented = False

    finding = get_finding(
        reconstruct(collection)
    )

    assert finding.status == Status.FAIL
    assert finding.evidence_reference == REFERENCE


def test_missing_reference_does_not_pass(collection):
    policy = collection.configuration.certificate_services

    policy.evidence_references.pop(
        "ca_inventory_documented"
    )

    finding = get_finding(
        reconstruct(collection)
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


def test_conflicting_values_do_not_pass(collection):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    second.configuration.certificate_services.ca_inventory_documented = False

    reconstructed = reconstruct(
        collection,
        second,
    )

    finding = get_finding(reconstructed)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert (
        reconstructed.certificate_services.ca_inventory_documented
        is None
    )


def test_different_references_do_not_pass(collection):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    second.configuration.certificate_services.evidence_references[
        "ca_inventory_documented"
    ] = "OTHER-REFERENCE"

    reconstructed = reconstruct(
        collection,
        second,
    )

    finding = get_finding(reconstructed)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None

    assert (
        reconstructed.certificate_services.ca_inventory_documented
        is True
    )


def test_missing_reference_consensus_does_not_pass(collection):
    second = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    second.configuration.certificate_services.evidence_references.pop(
        "ca_inventory_documented"
    )

    finding = get_finding(
        reconstruct(collection, second)
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


def test_normalization_does_not_modify_source(collection):
    original = collection.model_dump_json()

    reconstruct(collection)

    assert collection.model_dump_json() == original
