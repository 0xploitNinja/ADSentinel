import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.evidence_grouping import (
    EvidenceGroup,
    group_collections,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.normalization_models import (
    ResolutionStatus,
)
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.collectors.scoped_normalization import (
    normalize_group,
    normalize_scoped_collections,
)
from adsentinel.core.configuration import (
    DomainConfiguration,
    PasswordPolicy,
)

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"
COLLECTOR = "ADS-COL-TEST"
FIELD = "password_policy.minimum_password_length"


def make_collection(
    scope_type=ScopeType.DOMAIN,
    controller_id=None,
    value=14,
    domain=DOMAIN,
):
    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=scope_type,
            domain=domain,
            controller_id=controller_id,
        ),
        collection=CollectionResult(
            collector_id=COLLECTOR,
            configuration=DomainConfiguration(
                domain=domain,
                password_policy=PasswordPolicy(
                    minimum_password_length=value,
                ),
            ),
            evidence=[
                EvidenceRecord(
                    source=EvidenceSource.OFFLINE_JSON,
                    collector_id=COLLECTOR,
                    description="Synthetic configuration evidence.",
                    status=CollectionStatus.PARTIAL,
                ),
            ],
        ),
    )


def get_observation(result, field=FIELD):
    return next(
        observation
        for observation in result.normalization.observations
        if observation.field_path == field
    )


def test_single_domain_normalization():
    result = normalize_scoped_collections(
        (make_collection(),),
        domain=DOMAIN,
    )

    assert result.domain == DOMAIN
    assert result.group_count == 1
    assert result.controller_count == 0
    assert result.unknown_count == 0
    assert result.total_conflicts == 0
    assert result.domain_result is not None


def test_domain_result_properties():
    result = normalize_scoped_collections(
        (make_collection(),),
        domain=DOMAIN,
    ).domain_result

    assert result.scope_type == ScopeType.DOMAIN
    assert result.domain == DOMAIN
    assert result.controller_id is None
    assert result.conflict_count == 0
    assert result.resolved_count == 1
    assert result.unavailable_count == 148


def test_single_controller_normalization():
    result = normalize_scoped_collections(
        (
            make_collection(
                ScopeType.DOMAIN_CONTROLLER,
                DC01,
            ),
        ),
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.controller_count == 1
    assert result.domain_result is None


def test_controller_result_properties():
    result = normalize_scoped_collections(
        (
            make_collection(
                ScopeType.DOMAIN_CONTROLLER,
                DC01,
            ),
        ),
        domain=DOMAIN,
    ).results[0]

    assert result.scope_type == ScopeType.DOMAIN_CONTROLLER
    assert result.controller_id == DC01
    assert result.domain == DOMAIN
    assert result.resolved_count == 1


def test_single_source_resolution():
    result = normalize_scoped_collections(
        (make_collection(),),
        domain=DOMAIN,
    ).domain_result

    observation = get_observation(result)

    assert observation.status == ResolutionStatus.SINGLE_SOURCE
    assert observation.resolved_value == 14


def test_consistent_sources():
    result = normalize_scoped_collections(
        (
            make_collection(value=14),
            make_collection(value=14),
        ),
        domain=DOMAIN,
    ).domain_result

    observation = get_observation(result)

    assert observation.status == ResolutionStatus.CONSISTENT
    assert observation.resolved_value == 14
    assert len(observation.observations) == 2


def test_conflicting_sources():
    result = normalize_scoped_collections(
        (
            make_collection(value=14),
            make_collection(value=12),
        ),
        domain=DOMAIN,
    )

    observation = get_observation(result.domain_result)

    assert observation.status == ResolutionStatus.CONFLICT
    assert observation.resolved_value is None
    assert result.total_conflicts == 1
    assert result.domain_result.conflict_count == 1


def test_conflicting_value_not_reconstructed():
    result = normalize_scoped_collections(
        (
            make_collection(value=14),
            make_collection(value=12),
        ),
        domain=DOMAIN,
    ).domain_result

    data = result.configuration.assessment_data()

    assert "minimum_password_length" not in data.get(
        "password_policy",
        {},
    )


def test_resolved_value_reconstructed():
    result = normalize_scoped_collections(
        (make_collection(value=14),),
        domain=DOMAIN,
    ).domain_result

    assert (
        result.configuration.password_policy.minimum_password_length
        == 14
    )


def test_unavailable_value():
    result = normalize_scoped_collections(
        (make_collection(value=None),),
        domain=DOMAIN,
    ).domain_result

    observation = get_observation(result)

    assert observation.status == ResolutionStatus.UNAVAILABLE
    assert observation.resolved_value is None
    assert result.resolved_count == 0
    assert result.unavailable_count == 149


def test_missing_source_does_not_create_conflict():
    result = normalize_scoped_collections(
        (
            make_collection(value=14),
            make_collection(value=None),
        ),
        domain=DOMAIN,
    ).domain_result

    observation = get_observation(result)

    assert observation.status == ResolutionStatus.SINGLE_SOURCE
    assert observation.resolved_value == 14


def test_independent_scope_values():
    collections = (
        make_collection(value=14),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
            value=12,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
            value=16,
        ),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 3
    assert result.controller_count == 2
    assert result.total_conflicts == 0

    values = {
        item.controller_id: get_observation(item).resolved_value
        for item in result.results
    }

    assert values == {
        None: 14,
        DC01: 12,
        DC02: 16,
    }


def test_conflict_isolated_to_original_scope():
    collections = (
        make_collection(value=14),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
            value=12,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
            value=16,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
            value=14,
        ),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    )

    scopes = {
        item.controller_id: item
        for item in result.results
    }

    assert scopes[DC01].conflict_count == 1
    assert scopes[DC02].conflict_count == 0
    assert scopes[None].conflict_count == 0
    assert result.total_conflicts == 1


def test_unknown_scope_isolation():
    unknown = make_collection(
        ScopeType.UNKNOWN,
        value=20,
    )

    result = normalize_scoped_collections(
        (
            make_collection(value=14),
            unknown,
        ),
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.unknown_count == 1
    assert result.total_conflicts == 0

    assert (
        get_observation(result.domain_result).resolved_value
        == 14
    )

    assert (
        result.unknown_collections[0].collection_id
        == unknown.collection_id
    )


def test_unknown_only_collections():
    result = normalize_scoped_collections(
        (make_collection(ScopeType.UNKNOWN),),
        domain=DOMAIN,
    )

    assert result.group_count == 0
    assert result.controller_count == 0
    assert result.unknown_count == 1
    assert result.total_conflicts == 0
    assert result.domain_result is None


def test_collection_ids_preserved():
    collections = (
        make_collection(),
        make_collection(),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    ).domain_result

    assert result.collection_ids == tuple(
        item.collection_id
        for item in collections
    )


def test_evidence_provenance_preserved():
    collection = make_collection()

    result = normalize_scoped_collections(
        (collection,),
        domain=DOMAIN,
    ).domain_result

    observation = get_observation(result).observations[0]

    assert observation.collection_id == collection.collection_id
    assert observation.collector_id == COLLECTOR

    assert observation.evidence_id == (
        collection.collection.evidence[0].evidence_id
    )


def test_original_collection_unchanged():
    collection = make_collection()

    original = collection.model_dump_json()

    normalize_scoped_collections(
        (collection,),
        domain=DOMAIN,
    )

    assert collection.model_dump_json() == original


def test_case_insensitive_domain_normalization():
    result = normalize_scoped_collections(
        (
            make_collection(domain=DOMAIN.upper()),
            make_collection(domain=DOMAIN),
        ),
        domain=DOMAIN.upper(),
    )

    assert result.domain == DOMAIN
    assert result.group_count == 1


def test_empty_collections_rejected():
    with pytest.raises(CollectionError):
        normalize_scoped_collections(
            (),
            domain=DOMAIN,
        )


def test_duplicate_collection_rejected():
    collection = make_collection()

    with pytest.raises(CollectionError):
        normalize_scoped_collections(
            (collection, collection),
            domain=DOMAIN,
        )


def test_cross_domain_collection_rejected():
    with pytest.raises(CollectionError):
        normalize_scoped_collections(
            (
                make_collection(
                    domain="other.example.com",
                ),
            ),
            domain=DOMAIN,
        )


def test_normalize_group_directly():
    collection = make_collection()

    grouped = group_collections(
        (collection,),
        domain=DOMAIN,
    )

    result = normalize_group(grouped.groups[0])

    assert result.scope_key == collection.scope_key
    assert result.resolved_count == 1


def test_empty_group_rejected():
    group = EvidenceGroup(
        scope_key=("domain", DOMAIN, None),
        collections=(),
    )

    with pytest.raises(CollectionError):
        normalize_group(group)


def test_unknown_group_rejected():
    collection = make_collection(ScopeType.UNKNOWN)

    group = EvidenceGroup(
        scope_key=collection.scope_key,
        collections=(collection,),
    )

    with pytest.raises(CollectionError):
        normalize_group(group)


def test_mixed_scope_group_rejected():
    first = make_collection()

    second = make_collection(
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )

    group = EvidenceGroup(
        scope_key=first.scope_key,
        collections=(first, second),
    )

    with pytest.raises(CollectionError):
        normalize_group(group)


def test_deterministic_scope_order():
    collections = (
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
        ),
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    )

    keys = tuple(
        item.scope_key
        for item in result.results
    )

    assert keys == tuple(sorted(keys))


def test_normalized_inventory_preserved():
    result = normalize_scoped_collections(
        (make_collection(),),
        domain=DOMAIN,
    ).domain_result

    fields = tuple(
        observation.field_path
        for observation in result.normalization.observations
    )

    assert len(fields) == 149
    assert len(set(fields)) == 149


def test_independent_normalized_configurations():
    collections = (
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    )

    first, second = result.results

    assert first.configuration is not second.configuration
    assert first.normalization is not second.normalization


def test_conflicts_counted_across_groups():
    collections = (
        make_collection(value=14),
        make_collection(value=12),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
            value=14,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
            value=16,
        ),
    )

    result = normalize_scoped_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.total_conflicts == 2
