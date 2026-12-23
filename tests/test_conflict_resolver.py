from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
    resolve_field,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
    ResolutionStatus,
)
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.configuration import (
    DomainConfiguration,
    PasswordPolicy,
)

DOMAIN = "lab.example.com"
FIELD = "password_policy.minimum_password_length"


def make_observation(
    value=14,
    evidence_id="LAB-EVIDENCE-001",
    field_path=FIELD,
):
    return EvidenceObservation(
        field_path=field_path,
        value=value,
        evidence_id=evidence_id,
        collection_id=f"COL-{evidence_id}",
        collector_id="ADS-COL-TEST",
    )


@pytest.fixture
def windows_collection():
    return WindowsCollector().collect(
        Path("tests/fixtures/windows_security_policy.inf"),
        domain=DOMAIN,
    )


@pytest.fixture
def linux_collection():
    return LinuxCollector().collect(
        Path("tests/fixtures/domain_configuration.json"),
        domain=DOMAIN,
    )


def test_unavailable_field():
    result = resolve_field(FIELD, ())

    assert result.status == ResolutionStatus.UNAVAILABLE
    assert result.resolved_value is None
    assert result.observations == ()
    assert result.reason


@pytest.mark.parametrize("value", [14, 0, True, False, "enabled"])
def test_single_source_resolution(value):
    observation = make_observation(value)

    result = resolve_field(FIELD, (observation,))

    assert result.status == ResolutionStatus.SINGLE_SOURCE
    assert result.resolved_value == value
    assert type(result.resolved_value) is type(value)
    assert result.observations == (observation,)


@pytest.mark.parametrize("value", [14, 0, True, False, "enabled"])
def test_consistent_resolution(value):
    observations = (
        make_observation(value, "LAB-EVIDENCE-001"),
        make_observation(value, "LAB-EVIDENCE-002"),
    )

    result = resolve_field(FIELD, observations)

    assert result.status == ResolutionStatus.CONSISTENT
    assert result.resolved_value == value
    assert type(result.resolved_value) is type(value)
    assert result.observations == observations


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (14, 8),
        (True, False),
        (True, 1),
        (False, 0),
        (14, "14"),
        ("enabled", "disabled"),
    ],
)
def test_conflicting_resolution(first, second):
    observations = (
        make_observation(first, "LAB-EVIDENCE-001"),
        make_observation(second, "LAB-EVIDENCE-002"),
    )

    result = resolve_field(FIELD, observations)

    assert result.status == ResolutionStatus.CONFLICT
    assert result.resolved_value is None
    assert result.observations == observations


def test_conflict_independent_of_source_order():
    first = make_observation(14, "LAB-EVIDENCE-001")
    second = make_observation(8, "LAB-EVIDENCE-002")

    forward = resolve_field(FIELD, (first, second))
    reverse = resolve_field(FIELD, (second, first))

    assert forward.status == reverse.status
    assert forward.status == ResolutionStatus.CONFLICT
    assert forward.resolved_value is None
    assert reverse.resolved_value is None


def test_majority_does_not_override_conflict():
    observations = (
        make_observation(14, "LAB-EVIDENCE-001"),
        make_observation(14, "LAB-EVIDENCE-002"),
        make_observation(8, "LAB-EVIDENCE-003"),
    )

    result = resolve_field(FIELD, observations)

    assert result.status == ResolutionStatus.CONFLICT
    assert result.resolved_value is None


def test_field_identity_mismatch():
    observation = make_observation(
        field_path="password_policy.password_history_count",
    )

    with pytest.raises(
        CollectionError,
        match="Observation field identity is inconsistent",
    ):
        resolve_field(FIELD, (observation,))


def test_duplicate_evidence_observations():
    observation = make_observation()

    with pytest.raises(
        CollectionError,
        match="Duplicate evidence observations detected",
    ):
        resolve_field(FIELD, (observation, observation))


def test_empty_collections_rejected():
    with pytest.raises(
        CollectionError,
        match="At least one collection result is required",
    ):
        normalize_collections((), domain=DOMAIN)


@pytest.mark.parametrize("domain", ["", " ", "\t"])
def test_blank_domain_rejected(linux_collection, domain):
    with pytest.raises(
        CollectionError,
        match="Assessment domain is required",
    ):
        normalize_collections(
            (linux_collection,),
            domain=domain,
        )


def test_domain_mismatch_rejected(linux_collection):
    with pytest.raises(
        CollectionError,
        match="Collection domain does not match assessment scope",
    ):
        normalize_collections(
            (linux_collection,),
            domain="different.example.com",
        )


def test_case_insensitive_domain_matching(linux_collection):
    result = normalize_collections(
        (linux_collection,),
        domain=DOMAIN.upper(),
    )

    assert result.domain == DOMAIN.upper()
    assert result.resolved_count == 4


def test_duplicate_collection_rejected(linux_collection):
    with pytest.raises(
        CollectionError,
        match="Duplicate collection result detected",
    ):
        normalize_collections(
            (linux_collection, linux_collection),
            domain=DOMAIN,
        )


def test_duplicate_evidence_identity_rejected(linux_collection):
    duplicate = linux_collection.model_copy(
        update={"collection_id": "LAB-DIFFERENT-COLLECTION"},
    )

    with pytest.raises(
        CollectionError,
        match="Duplicate evidence identity detected",
    ):
        normalize_collections(
            (linux_collection, duplicate),
            domain=DOMAIN,
        )


def test_unknown_configuration_field(
    linux_collection,
    monkeypatch,
):
    observation = make_observation(
        field_path="unknown_policy.unknown_field",
    )

    monkeypatch.setattr(
        "adsentinel.collectors.conflict_resolver.extract_observations",
        lambda collection: (observation,),
    )

    with pytest.raises(
        CollectionError,
        match="Unknown configuration observation field",
    ):
        normalize_collections(
            (linux_collection,),
            domain=DOMAIN,
        )


def test_single_collection_normalization(linux_collection):
    result = normalize_collections(
        (linux_collection,),
        domain=DOMAIN,
    )

    assert result.total_fields == 149
    assert result.resolved_count == 4
    assert result.conflict_count == 0
    assert result.unavailable_count == 145


def test_multiple_collection_normalization(
    windows_collection,
    linux_collection,
):
    result = normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    assert result.total_fields == 149
    assert result.resolved_count == 9
    assert result.conflict_count == 0
    assert result.unavailable_count == 140

    consistent = sum(
        observation.status == ResolutionStatus.CONSISTENT
        for observation in result.observations
    )

    single_source = sum(
        observation.status == ResolutionStatus.SINGLE_SOURCE
        for observation in result.observations
    )

    assert consistent == 4
    assert single_source == 5


def test_conflicting_collection_normalization(
    windows_collection,
    linux_collection,
):
    configuration = DomainConfiguration(
        domain=DOMAIN,
        password_policy=PasswordPolicy(
            minimum_password_length=8,
            password_history_count=24,
            complexity_enabled=True,
            reversible_encryption_enabled=False,
        ),
    )

    conflicting = linux_collection.model_copy(
        update={"configuration": configuration},
    )

    result = normalize_collections(
        (windows_collection, conflicting),
        domain=DOMAIN,
    )

    assert result.total_fields == 149
    assert result.resolved_count == 8
    assert result.conflict_count == 1
    assert result.unavailable_count == 140

    conflict = next(
        observation
        for observation in result.observations
        if observation.field_path == FIELD
    )

    assert conflict.status == ResolutionStatus.CONFLICT
    assert conflict.resolved_value is None

    assert {
        observation.value
        for observation in conflict.observations
    } == {8, 14}


def test_empty_configuration_normalization(linux_collection):
    collection = linux_collection.model_copy(
        update={
            "configuration": DomainConfiguration(
                domain=DOMAIN,
            ),
        },
    )

    result = normalize_collections(
        (collection,),
        domain=DOMAIN,
    )

    assert result.total_fields == 149
    assert result.resolved_count == 0
    assert result.conflict_count == 0
    assert result.unavailable_count == 149


def test_normalized_field_order(
    windows_collection,
    linux_collection,
):
    result = normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    paths = [
        observation.field_path
        for observation in result.observations
    ]

    assert paths == sorted(paths)
    assert len(paths) == len(set(paths))


def test_resolution_independent_of_collection_order(
    windows_collection,
    linux_collection,
):
    forward = normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    reverse = normalize_collections(
        (linux_collection, windows_collection),
        domain=DOMAIN,
    )

    def resolution_summary(result):
        return {
            observation.field_path: (
                observation.status,
                observation.resolved_value,
            )
            for observation in result.observations
        }

    assert resolution_summary(forward) == resolution_summary(reverse)


def test_collection_inputs_remain_unchanged(
    windows_collection,
    linux_collection,
):
    original_windows = windows_collection.model_dump_json()
    original_linux = linux_collection.model_dump_json()

    normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    assert windows_collection.model_dump_json() == original_windows
    assert linux_collection.model_dump_json() == original_linux


def test_normalization_preserves_provenance(
    windows_collection,
    linux_collection,
):
    result = normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    observation = next(
        observation
        for observation in result.observations
        if observation.field_path == FIELD
    )

    assert {
        evidence.evidence_id
        for evidence in observation.observations
    } == {
        windows_collection.evidence[0].evidence_id,
        linux_collection.evidence[0].evidence_id,
    }

    assert {
        evidence.collection_id
        for evidence in observation.observations
    } == {
        windows_collection.collection_id,
        linux_collection.collection_id,
    }


def test_normalization_counter_consistency(
    windows_collection,
    linux_collection,
):
    result = normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )

    assert result.total_fields == (
        result.resolved_count
        + result.conflict_count
        + result.unavailable_count
    )
