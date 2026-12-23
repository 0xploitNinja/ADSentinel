from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.access import AccessPolicy
from adsentinel.collectors.configuration import (
    AssessmentScope,
    CollectionConfiguration,
    CollectionMode,
    EvidenceInput,
    Platform,
)
from adsentinel.collectors.models import EvidenceSource

DOMAIN = "lab.example.com"
AUTHORIZATION = "LAB-AUTH-001"


@pytest.fixture
def scope():
    return AssessmentScope(
        domain=DOMAIN,
        authorization_reference=AUTHORIZATION,
    )


@pytest.fixture
def access_policy():
    return AccessPolicy(
        authorization_reference=AUTHORIZATION,
    )


@pytest.fixture
def windows_source():
    return EvidenceInput(
        source=EvidenceSource.WINDOWS_EXPORT,
        path=Path("tests/fixtures/windows_security_policy.inf"),
        platform=Platform.WINDOWS,
    )


@pytest.fixture
def linux_source():
    return EvidenceInput(
        source=EvidenceSource.LINUX_EXPORT,
        path=Path("tests/fixtures/domain_configuration.json"),
        platform=Platform.LINUX,
    )


def test_valid_scope(scope):
    assert scope.domain == DOMAIN
    assert scope.authorization_reference == AUTHORIZATION


@pytest.mark.parametrize(
    "domain",
    ["", " ", "\t", " lab.example.com", "lab.example.com ", "x" * 254],
)
def test_invalid_domain(domain):
    with pytest.raises(ValidationError):
        AssessmentScope(
            domain=domain,
            authorization_reference=AUTHORIZATION,
        )


@pytest.mark.parametrize(
    "reference",
    ["", " ", "\t", " LAB-AUTH-001", "LAB-AUTH-001 ", "x" * 201],
)
def test_invalid_authorization_reference(reference):
    with pytest.raises(ValidationError):
        AssessmentScope(
            domain=DOMAIN,
            authorization_reference=reference,
        )


@pytest.mark.parametrize(
    ("source", "platform"),
    [
        (EvidenceSource.WINDOWS_EXPORT, Platform.WINDOWS),
        (EvidenceSource.LINUX_EXPORT, Platform.LINUX),
        (EvidenceSource.WINDOWS_EXPORT, Platform.UNKNOWN),
        (EvidenceSource.LINUX_EXPORT, Platform.UNKNOWN),
        (EvidenceSource.OFFLINE_JSON, Platform.UNKNOWN),
        (EvidenceSource.MANUAL_ATTESTATION, Platform.UNKNOWN),
    ],
)
def test_valid_source_platform(source, platform):
    evidence = EvidenceInput(
        source=source,
        path=Path("synthetic-evidence.json"),
        platform=platform,
    )

    assert evidence.source == source
    assert evidence.platform == platform


@pytest.mark.parametrize(
    ("source", "platform"),
    [
        (EvidenceSource.WINDOWS_EXPORT, Platform.LINUX),
        (EvidenceSource.LINUX_EXPORT, Platform.WINDOWS),
    ],
)
def test_inconsistent_source_platform(source, platform):
    with pytest.raises(
        ValidationError,
        match="Evidence source and platform are inconsistent",
    ):
        EvidenceInput(
            source=source,
            path=Path("synthetic-evidence.json"),
            platform=platform,
        )


def test_valid_configuration(scope, access_policy, windows_source):
    config = CollectionConfiguration(
        scope=scope,
        access_policy=access_policy,
        sources=(windows_source,),
    )

    assert config.schema_version == "1.0"
    assert config.mode == CollectionMode.OFFLINE
    assert len(config.sources) == 1
    assert config.scope.domain == DOMAIN


def test_multiple_sources(
    scope,
    access_policy,
    windows_source,
    linux_source,
):
    config = CollectionConfiguration(
        scope=scope,
        access_policy=access_policy,
        sources=(windows_source, linux_source),
    )

    assert len(config.sources) == 2


def test_duplicate_sources(scope, access_policy, windows_source):
    with pytest.raises(
        ValidationError,
        match="Duplicate evidence input detected",
    ):
        CollectionConfiguration(
            scope=scope,
            access_policy=access_policy,
            sources=(windows_source, windows_source),
        )


def test_empty_sources(scope, access_policy):
    with pytest.raises(ValidationError):
        CollectionConfiguration(
            scope=scope,
            access_policy=access_policy,
            sources=(),
        )


def test_excessive_sources(scope, access_policy):
    sources = tuple(
        EvidenceInput(
            source=EvidenceSource.OFFLINE_JSON,
            path=Path(f"synthetic-{index}.json"),
        )
        for index in range(101)
    )

    with pytest.raises(ValidationError):
        CollectionConfiguration(
            scope=scope,
            access_policy=access_policy,
            sources=sources,
        )


def test_authorization_mismatch(scope, windows_source):
    policy = AccessPolicy(
        authorization_reference="DIFFERENT-AUTH-001",
    )

    with pytest.raises(
        ValidationError,
        match="Authorization references do not match",
    ):
        CollectionConfiguration(
            scope=scope,
            access_policy=policy,
            sources=(windows_source,),
        )


@pytest.mark.parametrize(
    "settings",
    [
        {"read_only": False},
        {"least_privilege": False},
        {"credential_storage_allowed": True},
    ],
)
def test_unsafe_access_policy(scope, windows_source, settings):
    policy = AccessPolicy(
        authorization_reference=AUTHORIZATION,
        **settings,
    )

    with pytest.raises(ValidationError):
        CollectionConfiguration(
            scope=scope,
            access_policy=policy,
            sources=(windows_source,),
        )


def test_hybrid_mode_rejected(scope, access_policy, windows_source):
    with pytest.raises(
        ValidationError,
        match="Hybrid collection is not implemented",
    ):
        CollectionConfiguration(
            mode=CollectionMode.HYBRID,
            scope=scope,
            access_policy=access_policy,
            sources=(windows_source,),
        )


def test_missing_access_policy(scope, windows_source):
    with pytest.raises(ValidationError):
        CollectionConfiguration(
            scope=scope,
            sources=(windows_source,),
        )


def test_unsupported_schema_version(
    scope,
    access_policy,
    windows_source,
):
    with pytest.raises(ValidationError):
        CollectionConfiguration(
            schema_version="2.0",
            scope=scope,
            access_policy=access_policy,
            sources=(windows_source,),
        )


def test_unexpected_configuration_field(
    scope,
    access_policy,
    windows_source,
):
    with pytest.raises(ValidationError):
        CollectionConfiguration(
            scope=scope,
            access_policy=access_policy,
            sources=(windows_source,),
            unexpected="synthetic-value",
        )


def test_scope_immutability(scope):
    with pytest.raises(ValidationError):
        scope.domain = "different.example.com"


def test_evidence_input_immutability(windows_source):
    with pytest.raises(ValidationError):
        windows_source.path = Path("different.inf")


def test_configuration_immutability(
    scope,
    access_policy,
    windows_source,
):
    config = CollectionConfiguration(
        scope=scope,
        access_policy=access_policy,
        sources=(windows_source,),
    )

    with pytest.raises(ValidationError):
        config.sources = ()

    assert isinstance(config.sources, tuple)


def test_configuration_json_roundtrip(
    scope,
    access_policy,
    windows_source,
    linux_source,
):
    original = CollectionConfiguration(
        scope=scope,
        access_policy=access_policy,
        sources=(windows_source, linux_source),
    )

    restored = CollectionConfiguration.model_validate_json(
        original.model_dump_json()
    )

    assert restored == original
    assert isinstance(restored.sources, tuple)
    assert isinstance(restored.sources[0].path, Path)
