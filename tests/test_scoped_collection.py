import pytest
from pydantic import ValidationError

from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.models import CollectionResult
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.configuration import DomainConfiguration

DOMAIN = "lab.example.com"
CONTROLLER = "dc01.lab.example.com"


@pytest.fixture
def collection():
    return CollectionResult(
        collector_id="ADS-COL-TEST",
        configuration=DomainConfiguration(
            domain=DOMAIN,
        ),
    )


@pytest.fixture
def domain_scope():
    return EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )


@pytest.fixture
def controller_scope():
    return EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=CONTROLLER,
    )


@pytest.fixture
def unknown_scope():
    return EvidenceScope(
        scope_type=ScopeType.UNKNOWN,
        domain=DOMAIN,
    )


def test_domain_scoped_collection(collection, domain_scope):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert scoped.scope == domain_scope
    assert scoped.collection == collection


def test_controller_scoped_collection(
    collection,
    controller_scope,
):
    scoped = ScopedCollection(
        scope=controller_scope,
        collection=collection,
    )

    assert scoped.scope.controller_id == CONTROLLER


def test_unknown_scoped_collection(collection, unknown_scope):
    scoped = ScopedCollection(
        scope=unknown_scope,
        collection=collection,
    )

    assert scoped.scope.scope_type == ScopeType.UNKNOWN


def test_domain_scope_key(collection, domain_scope):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert scoped.scope_key == (
        "domain",
        DOMAIN,
        None,
    )


def test_controller_scope_key(collection, controller_scope):
    scoped = ScopedCollection(
        scope=controller_scope,
        collection=collection,
    )

    assert scoped.scope_key == (
        "domain_controller",
        DOMAIN,
        CONTROLLER,
    )


def test_unknown_scope_key(collection, unknown_scope):
    scoped = ScopedCollection(
        scope=unknown_scope,
        collection=collection,
    )

    assert scoped.scope_key == (
        "unknown",
        DOMAIN,
        None,
    )


def test_collection_id_preserved(collection, domain_scope):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert scoped.collection_id == collection.collection_id


def test_collector_id_preserved(collection, domain_scope):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert scoped.collection.collector_id == "ADS-COL-TEST"


def test_domain_scope_properties(collection, domain_scope):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert scoped.is_domain_scoped
    assert not scoped.is_controller_scoped
    assert not scoped.is_unknown_scoped


def test_controller_scope_properties(
    collection,
    controller_scope,
):
    scoped = ScopedCollection(
        scope=controller_scope,
        collection=collection,
    )

    assert not scoped.is_domain_scoped
    assert scoped.is_controller_scoped
    assert not scoped.is_unknown_scoped


def test_unknown_scope_properties(collection, unknown_scope):
    scoped = ScopedCollection(
        scope=unknown_scope,
        collection=collection,
    )

    assert not scoped.is_domain_scoped
    assert not scoped.is_controller_scoped
    assert scoped.is_unknown_scoped


@pytest.mark.parametrize(
    "scope_type",
    tuple(ScopeType),
)
def test_domain_mismatch_rejected(collection, scope_type):
    scope = EvidenceScope(
        scope_type=scope_type,
        domain="other.example.com",
        controller_id=(
            "dc01.other.example.com"
            if scope_type == ScopeType.DOMAIN_CONTROLLER
            else None
        ),
    )

    with pytest.raises(ValidationError):
        ScopedCollection(
            scope=scope,
            collection=collection,
        )


def test_case_insensitive_domain_matching(collection):
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN.upper(),
    )

    scoped = ScopedCollection(
        scope=scope,
        collection=collection,
    )

    assert scoped.scope_key == (
        "domain",
        DOMAIN,
        None,
    )


def test_case_insensitive_controller_matching(collection):
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN.upper(),
        controller_id=CONTROLLER.upper(),
    )

    scoped = ScopedCollection(
        scope=scope,
        collection=collection,
    )

    assert scoped.scope_key == (
        "domain_controller",
        DOMAIN,
        CONTROLLER,
    )


@pytest.mark.parametrize(
    "controller_id",
    (
        "dc01",
        "dc01.other.example.com",
        "dc01.notlab.example.com",
        "dc_01.lab.example.com",
        "dc01.lab.example.com.",
        "dc01..lab.example.com",
        "lab.example.com",
    ),
)
def test_invalid_controller_identity(collection, controller_id):
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=controller_id,
    )

    with pytest.raises(ValidationError):
        ScopedCollection(
            scope=scope,
            collection=collection,
        )


@pytest.mark.parametrize(
    "scope_type",
    tuple(ScopeType),
)
def test_json_roundtrip(collection, scope_type):
    scope = EvidenceScope(
        scope_type=scope_type,
        domain=DOMAIN,
        controller_id=(
            CONTROLLER
            if scope_type == ScopeType.DOMAIN_CONTROLLER
            else None
        ),
    )

    scoped = ScopedCollection(
        scope=scope,
        collection=collection,
    )

    restored = ScopedCollection.model_validate_json(
        scoped.model_dump_json()
    )

    assert restored == scoped
    assert restored.scope_key == scoped.scope_key
    assert restored.collection_id == scoped.collection_id


def test_extra_fields_rejected(collection, domain_scope):
    with pytest.raises(ValidationError):
        ScopedCollection(
            scope=domain_scope,
            collection=collection,
            unexpected=True,
        )


def test_invalid_scope_type_rejected(collection):
    with pytest.raises(ValidationError):
        ScopedCollection(
            scope="domain",
            collection=collection,
        )


def test_invalid_collection_type_rejected(domain_scope):
    with pytest.raises(ValidationError):
        ScopedCollection(
            scope=domain_scope,
            collection="invalid",
        )


def test_scope_wrapper_is_frozen(
    collection,
    domain_scope,
    controller_scope,
):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    with pytest.raises(ValidationError):
        scoped.scope = controller_scope


def test_collection_wrapper_is_frozen(
    collection,
    domain_scope,
):
    scoped = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    replacement = CollectionResult(
        collector_id="ADS-COL-OTHER",
        configuration=DomainConfiguration(
            domain=DOMAIN,
        ),
    )

    with pytest.raises(ValidationError):
        scoped.collection = replacement


def test_independent_scope_keys(
    collection,
    domain_scope,
    controller_scope,
):
    first = ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    second = ScopedCollection(
        scope=controller_scope,
        collection=collection,
    )

    assert first.scope_key != second.scope_key


def test_original_collection_preserved(
    collection,
    domain_scope,
):
    original = collection.model_dump_json()

    ScopedCollection(
        scope=domain_scope,
        collection=collection,
    )

    assert collection.model_dump_json() == original
