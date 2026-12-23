from datetime import UTC

import pytest
from pydantic import ValidationError

from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
    NormalizationResult,
    NormalizedObservation,
    ResolutionStatus,
)

DOMAIN = "lab.example.com"
FIELD = "password_policy.minimum_password_length"


def make_observation(value=14, evidence_id="LAB-EVIDENCE-001"):
    return EvidenceObservation(
        field_path=FIELD,
        value=value,
        evidence_id=evidence_id,
        collection_id="LAB-COLLECTION-001",
        collector_id="ADS-COL-WIN",
    )


def test_valid_evidence_observation():
    observation = make_observation()

    assert observation.field_path == FIELD
    assert observation.value == 14
    assert observation.evidence_id == "LAB-EVIDENCE-001"
    assert observation.collection_id == "LAB-COLLECTION-001"
    assert observation.collector_id == "ADS-COL-WIN"


@pytest.mark.parametrize("value", [True, False, 0, 14, "enabled"])
def test_supported_observation_values(value):
    observation = make_observation(value)

    assert observation.value == value
    assert type(observation.value) is type(value)


@pytest.mark.parametrize("value", [None, 1.5, [], {}, b"invalid"])
def test_unsupported_observation_values(value):
    with pytest.raises(ValidationError):
        make_observation(value)


@pytest.mark.parametrize(
    "field",
    [
        "field_path",
        "evidence_id",
        "collection_id",
        "collector_id",
    ],
)
def test_empty_observation_identifiers(field):
    data = make_observation().model_dump()
    data[field] = ""

    with pytest.raises(ValidationError):
        EvidenceObservation.model_validate(data)


def test_unexpected_observation_field():
    data = make_observation().model_dump()
    data["unexpected"] = "synthetic"

    with pytest.raises(ValidationError):
        EvidenceObservation.model_validate(data)


def test_observation_immutability():
    observation = make_observation()

    with pytest.raises(ValidationError):
        observation.value = 8


def test_consistent_observation():
    first = make_observation(14, "LAB-EVIDENCE-001")
    second = make_observation(14, "LAB-EVIDENCE-002")

    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.CONSISTENT,
        resolved_value=14,
        observations=(first, second),
    )

    assert normalized.status == ResolutionStatus.CONSISTENT
    assert normalized.resolved_value == 14
    assert len(normalized.observations) == 2


def test_single_source_observation():
    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.SINGLE_SOURCE,
        resolved_value=14,
        observations=(make_observation(),),
    )

    assert normalized.resolved_value == 14
    assert len(normalized.observations) == 1


def test_conflicting_observation():
    first = make_observation(14, "LAB-EVIDENCE-001")
    second = make_observation(8, "LAB-EVIDENCE-002")

    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.CONFLICT,
        observations=(first, second),
    )

    assert normalized.resolved_value is None
    assert len(normalized.observations) == 2


def test_unavailable_observation():
    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.UNAVAILABLE,
    )

    assert normalized.resolved_value is None
    assert normalized.observations == ()


def test_normalized_observation_immutability():
    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.UNAVAILABLE,
    )

    with pytest.raises(ValidationError):
        normalized.resolved_value = 14


def test_invalid_resolution_status():
    with pytest.raises(ValidationError):
        NormalizedObservation(
            field_path=FIELD,
            status="Invalid",
        )


def test_empty_normalization_result():
    result = NormalizationResult(domain=DOMAIN)

    assert result.total_fields == 0
    assert result.resolved_count == 0
    assert result.conflict_count == 0
    assert result.unavailable_count == 0


def test_normalization_counters():
    consistent = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.CONSISTENT,
        resolved_value=14,
        observations=(
            make_observation(14, "LAB-EVIDENCE-001"),
            make_observation(14, "LAB-EVIDENCE-002"),
        ),
    )

    single_evidence = EvidenceObservation(
        field_path="password_policy.password_history_count",
        value=24,
        evidence_id="LAB-EVIDENCE-003",
        collection_id="LAB-COLLECTION-002",
        collector_id="ADS-COL-LNX",
    )

    single = NormalizedObservation(
        field_path=single_evidence.field_path,
        status=ResolutionStatus.SINGLE_SOURCE,
        resolved_value=24,
        observations=(single_evidence,),
    )

    conflict_field = "password_policy.complexity_enabled"

    conflicting_evidence = tuple(
        EvidenceObservation(
            field_path=conflict_field,
            value=value,
            evidence_id=f"LAB-EVIDENCE-{index}",
            collection_id=f"LAB-COLLECTION-{index}",
            collector_id="ADS-COL-LNX",
        )
        for index, value in enumerate((True, False), start=4)
    )

    conflict = NormalizedObservation(
        field_path=conflict_field,
        status=ResolutionStatus.CONFLICT,
        observations=conflicting_evidence,
    )

    unavailable = NormalizedObservation(
        field_path="password_policy.reversible_encryption_enabled",
        status=ResolutionStatus.UNAVAILABLE,
    )

    result = NormalizationResult(
        domain=DOMAIN,
        observations=(
            consistent,
            single,
            conflict,
            unavailable,
        ),
    )

    assert result.total_fields == 4
    assert result.resolved_count == 2
    assert result.conflict_count == 1
    assert result.unavailable_count == 1

    assert result.total_fields == (
        result.resolved_count
        + result.conflict_count
        + result.unavailable_count
    )


def test_normalization_timestamp():
    result = NormalizationResult(domain=DOMAIN)

    assert result.timestamp.tzinfo == UTC


def test_unique_normalization_identifiers():
    first = NormalizationResult(domain=DOMAIN)
    second = NormalizationResult(domain=DOMAIN)

    assert first.normalization_id != second.normalization_id


@pytest.mark.parametrize("domain", ["", "x" * 254, None, 123])
def test_invalid_normalization_domain(domain):
    with pytest.raises(ValidationError):
        NormalizationResult(domain=domain)


def test_normalization_result_immutability():
    result = NormalizationResult(domain=DOMAIN)

    with pytest.raises(ValidationError):
        result.domain = "different.example.com"


def test_normalization_json_roundtrip():
    normalized = NormalizedObservation(
        field_path=FIELD,
        status=ResolutionStatus.SINGLE_SOURCE,
        resolved_value=14,
        observations=(make_observation(),),
    )

    original = NormalizationResult(
        domain=DOMAIN,
        observations=(normalized,),
    )

    restored = NormalizationResult.model_validate_json(
        original.model_dump_json()
    )

    assert restored == original
    assert isinstance(restored.observations, tuple)
    assert isinstance(restored.observations[0].observations, tuple)
    assert restored.observations[0].resolved_value == 14
