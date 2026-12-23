import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.evidence_grouping import (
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
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.configuration import DomainConfiguration

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"
COLLECTOR = "ADS-COL-TEST"


def make_collection(
    scope_type=ScopeType.DOMAIN,
    controller_id=None,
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


def test_single_domain_collection():
    collection = make_collection()

    result = group_collections(
        (collection,),
        domain=DOMAIN,
    )

    assert result.domain == DOMAIN
    assert result.group_count == 1
    assert result.controller_count == 0
    assert result.unknown_count == 0
    assert result.total_collections == 1


def test_single_controller_collection():
    collection = make_collection(
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )

    result = group_collections(
        (collection,),
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.controller_count == 1
    assert result.groups[0].controller_id == DC01


def test_domain_group_properties():
    result = group_collections(
        (make_collection(),),
        domain=DOMAIN,
    )

    group = result.groups[0]

    assert group.scope_type == ScopeType.DOMAIN
    assert group.domain == DOMAIN
    assert group.controller_id is None
    assert group.collection_count == 1


def test_controller_group_properties():
    result = group_collections(
        (
            make_collection(
                ScopeType.DOMAIN_CONTROLLER,
                DC01,
            ),
        ),
        domain=DOMAIN,
    )

    group = result.groups[0]

    assert group.scope_type == ScopeType.DOMAIN_CONTROLLER
    assert group.domain == DOMAIN
    assert group.controller_id == DC01
    assert group.collection_count == 1


def test_multiple_domain_collections_grouped():
    first = make_collection()
    second = make_collection()

    result = group_collections(
        (first, second),
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.groups[0].collection_count == 2


def test_same_controller_collections_grouped():
    collections = (
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.controller_count == 1
    assert result.groups[0].collection_count == 2


def test_independent_controller_groups():
    collections = (
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
        ),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 2
    assert result.controller_count == 2

    assert {
        group.controller_id
        for group in result.groups
    } == {DC01, DC02}


def test_domain_controller_isolation():
    collections = (
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 2

    assert {
        group.scope_type
        for group in result.groups
    } == {
        ScopeType.DOMAIN,
        ScopeType.DOMAIN_CONTROLLER,
    }


def test_unknown_collection_isolated():
    unknown = make_collection(ScopeType.UNKNOWN)

    result = group_collections(
        (make_collection(), unknown),
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.unknown_count == 1
    assert result.total_collections == 2

    assert (
        result.unknown_collections[0].collection_id
        == unknown.collection_id
    )


def test_unknown_only_collections():
    result = group_collections(
        (
            make_collection(ScopeType.UNKNOWN),
            make_collection(ScopeType.UNKNOWN),
        ),
        domain=DOMAIN,
    )

    assert result.group_count == 0
    assert result.controller_count == 0
    assert result.unknown_count == 2
    assert result.total_collections == 2


def test_mixed_scope_accounting():
    collections = (
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
        ),
        make_collection(ScopeType.UNKNOWN),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 3
    assert result.controller_count == 2
    assert result.unknown_count == 1
    assert result.total_collections == 5


def test_case_insensitive_domain_grouping():
    collections = (
        make_collection(),
        make_collection(domain=DOMAIN.upper()),
    )

    result = group_collections(
        collections,
        domain=DOMAIN.upper(),
    )

    assert result.domain == DOMAIN
    assert result.group_count == 1
    assert result.groups[0].collection_count == 2


def test_case_insensitive_controller_grouping():
    collections = (
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01.upper(),
            DOMAIN.upper(),
        ),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert result.group_count == 1
    assert result.groups[0].controller_id == DC01
    assert result.groups[0].collection_count == 2


def test_deterministic_group_ordering():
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

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    keys = tuple(
        group.scope_key
        for group in result.groups
    )

    assert keys == tuple(sorted(keys))


def test_group_order_independent_of_input_order():
    collections = (
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC02,
        ),
    )

    first = group_collections(
        collections,
        domain=DOMAIN,
    )

    second = group_collections(
        tuple(reversed(collections)),
        domain=DOMAIN,
    )

    assert tuple(
        group.scope_key
        for group in first.groups
    ) == tuple(
        group.scope_key
        for group in second.groups
    )


def test_collection_order_preserved_within_group():
    collections = (
        make_collection(),
        make_collection(),
        make_collection(),
    )

    result = group_collections(
        collections,
        domain=DOMAIN,
    )

    assert tuple(
        item.collection_id
        for item in result.groups[0].collections
    ) == tuple(
        item.collection_id
        for item in collections
    )


def test_empty_collection_inventory_rejected():
    with pytest.raises(CollectionError):
        group_collections(
            (),
            domain=DOMAIN,
        )


@pytest.mark.parametrize(
    "domain",
    (
        "",
        " ",
        "\t",
        " lab.example.com",
        "lab.example.com ",
    ),
)
def test_invalid_requested_domain(domain):
    with pytest.raises(CollectionError):
        group_collections(
            (make_collection(),),
            domain=domain,
        )


@pytest.mark.parametrize(
    "scope_type,controller_id",
    (
        (ScopeType.DOMAIN, None),
        (
            ScopeType.DOMAIN_CONTROLLER,
            "dc01.other.example.com",
        ),
        (ScopeType.UNKNOWN, None),
    ),
)
def test_cross_domain_collection_rejected(
    scope_type,
    controller_id,
):
    collection = make_collection(
        scope_type,
        controller_id,
        "other.example.com",
    )

    with pytest.raises(CollectionError):
        group_collections(
            (collection,),
            domain=DOMAIN,
        )


def test_duplicate_collection_rejected():
    collection = make_collection()

    with pytest.raises(CollectionError):
        group_collections(
            (collection, collection),
            domain=DOMAIN,
        )


def test_duplicate_collection_across_scopes_rejected():
    first = make_collection()

    second = ScopedCollection(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
            controller_id=DC01,
        ),
        collection=first.collection.model_copy(
            deep=True,
        ),
    )

    with pytest.raises(CollectionError):
        group_collections(
            (first, second),
            domain=DOMAIN,
        )


def test_duplicate_evidence_id_rejected():
    first = make_collection()
    second = make_collection()

    second.collection.evidence[0].evidence_id = (
        first.collection.evidence[0].evidence_id
    )

    with pytest.raises(CollectionError):
        group_collections(
            (first, second),
            domain=DOMAIN,
        )


def test_duplicate_evidence_across_scopes_rejected():
    first = make_collection()

    second = make_collection(
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )

    second.collection.evidence[0].evidence_id = (
        first.collection.evidence[0].evidence_id
    )

    with pytest.raises(CollectionError):
        group_collections(
            (first, second),
            domain=DOMAIN,
        )


def test_duplicate_evidence_in_unknown_scope_rejected():
    first = make_collection()
    unknown = make_collection(ScopeType.UNKNOWN)

    unknown.collection.evidence[0].evidence_id = (
        first.collection.evidence[0].evidence_id
    )

    with pytest.raises(CollectionError):
        group_collections(
            (first, unknown),
            domain=DOMAIN,
        )


def test_mutated_collection_domain_rejected():
    collection = make_collection()

    collection.collection.configuration.domain = (
        "other.example.com"
    )

    with pytest.raises(CollectionError):
        group_collections(
            (collection,),
            domain=DOMAIN,
        )


def test_original_collections_preserved():
    collections = (
        make_collection(),
        make_collection(
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
        make_collection(ScopeType.UNKNOWN),
    )

    original = tuple(
        item.model_dump_json()
        for item in collections
    )

    group_collections(
        collections,
        domain=DOMAIN,
    )

    assert tuple(
        item.model_dump_json()
        for item in collections
    ) == original


def test_evidence_provenance_preserved():
    collection = make_collection()

    result = group_collections(
        (collection,),
        domain=DOMAIN,
    )

    grouped = result.groups[0].collections[0]

    assert grouped.collection_id == collection.collection_id
    assert grouped.collection.evidence == (
        collection.collection.evidence
    )
