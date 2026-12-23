from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
    resolve_field,
)
from adsentinel.collectors.field_inventory import (
    get_configuration_inventory,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
    NormalizationResult,
    ResolutionStatus,
)
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.configuration import (
    DomainConfiguration,
    PasswordPolicy,
)

DOMAIN = "lab.example.com"
FIELD = "password_policy.minimum_password_length"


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


@pytest.fixture
def normalized(windows_collection, linux_collection):
    return normalize_collections(
        (windows_collection, linux_collection),
        domain=DOMAIN,
    )


def replace_observation(result, field_path, replacement):
    return result.model_copy(
        update={
            "observations": tuple(
                replacement
                if observation.field_path == field_path
                else observation
                for observation in result.observations
            ),
        },
    )


def get_observation(result, field_path):
    return next(
        observation
        for observation in result.observations
        if observation.field_path == field_path
    )


def make_synthetic_result(field_path, value):
    evidence = EvidenceObservation(
        field_path=field_path,
        value=value,
        evidence_id="LAB-EVIDENCE-001",
        collection_id="LAB-COLLECTION-001",
        collector_id="ADS-COL-TEST",
    )

    observations = tuple(
        resolve_field(
            field,
            (evidence,) if field == field_path else (),
        )
        for field in get_configuration_inventory()
    )

    return NormalizationResult(
        domain=DOMAIN,
        observations=observations,
    )


def test_valid_configuration_reconstruction(normalized):
    configuration = build_normalized_configuration(normalized)

    assert isinstance(configuration, DomainConfiguration)
    assert configuration.domain == DOMAIN
    assert configuration.schema_version == "1.0"


def test_password_policy_reconstruction(normalized):
    configuration = build_normalized_configuration(normalized)

    policy = configuration.password_policy

    assert policy.minimum_password_length == 14
    assert policy.password_history_count == 24
    assert policy.complexity_enabled is True
    assert policy.reversible_encryption_enabled is False


def test_lockout_policy_reconstruction(normalized):
    configuration = build_normalized_configuration(normalized)

    policy = configuration.account_lockout_policy

    assert policy.lockout_threshold == 10
    assert policy.lockout_duration_minutes == 15
    assert policy.reset_counter_minutes == 15


def test_password_age_reconstruction(normalized):
    configuration = build_normalized_configuration(normalized)

    policy = configuration.password_age_policy

    assert policy.minimum_password_age_days == 1
    assert policy.maximum_password_age_days == 90


@pytest.mark.parametrize(
    "section",
    [
        "account_governance",
        "privileged_access",
        "service_accounts",
        "authentication",
        "domain_controller",
        "group_policy",
        "audit_logging",
    ],
)
def test_unavailable_sections_omitted(normalized, section):
    configuration = build_normalized_configuration(normalized)

    assert getattr(configuration, section) is None


def test_boolean_false_preserved():
    result = make_synthetic_result(
        "password_policy.reversible_encryption_enabled",
        False,
    )

    configuration = build_normalized_configuration(result)

    assert (
        configuration.password_policy.reversible_encryption_enabled
        is False
    )


def test_integer_zero_preserved():
    result = make_synthetic_result(
        "password_policy.password_history_count",
        0,
    )

    configuration = build_normalized_configuration(result)

    assert configuration.password_policy.password_history_count == 0
    assert type(
        configuration.password_policy.password_history_count
    ) is int


def test_missing_fields_not_defaulted():
    result = make_synthetic_result(FIELD, 14)

    configuration = build_normalized_configuration(result)

    assert configuration.password_policy.minimum_password_length == 14
    assert configuration.password_policy.password_history_count is None
    assert configuration.password_policy.complexity_enabled is None
    assert (
        configuration.password_policy.reversible_encryption_enabled
        is None
    )


def test_all_unavailable_configuration():
    result = NormalizationResult(
        domain=DOMAIN,
        observations=tuple(
            resolve_field(field, ())
            for field in get_configuration_inventory()
        ),
    )

    configuration = build_normalized_configuration(result)

    assert configuration.model_dump(exclude_none=True) == {
        "schema_version": "1.0",
        "domain": DOMAIN,
    }


def test_conflicting_field_omitted(
    windows_collection,
    linux_collection,
):
    conflicting = linux_collection.model_copy(
        update={
            "configuration": DomainConfiguration(
                domain=DOMAIN,
                password_policy=PasswordPolicy(
                    minimum_password_length=8,
                ),
            ),
        },
    )

    result = normalize_collections(
        (windows_collection, conflicting),
        domain=DOMAIN,
    )

    configuration = build_normalized_configuration(result)

    assert configuration.password_policy.minimum_password_length is None
    assert configuration.password_policy.password_history_count == 24


def test_unknown_field_rejected(normalized):
    observation = resolve_field("unknown_policy.field", ())

    result = normalized.model_copy(
        update={
            "observations": (
                *normalized.observations,
                observation,
            ),
        },
    )

    with pytest.raises(
        CollectionError,
        match="Unknown normalized configuration field",
    ):
        build_normalized_configuration(result)


def test_duplicate_field_rejected(normalized):
    result = normalized.model_copy(
        update={
            "observations": (
                *normalized.observations,
                normalized.observations[0],
            ),
        },
    )

    with pytest.raises(
        CollectionError,
        match="Duplicate normalized configuration field",
    ):
        build_normalized_configuration(result)


def test_incomplete_inventory_rejected(normalized):
    result = normalized.model_copy(
        update={
            "observations": normalized.observations[:-1],
        },
    )

    with pytest.raises(
        CollectionError,
        match="Normalized configuration inventory is incomplete",
    ):
        build_normalized_configuration(result)


def test_empty_inventory_rejected():
    result = NormalizationResult(domain=DOMAIN)

    with pytest.raises(
        CollectionError,
        match="Normalized configuration inventory is incomplete",
    ):
        build_normalized_configuration(result)


def test_inconsistent_status_rejected(normalized):
    observation = get_observation(normalized, FIELD)

    modified = observation.model_copy(
        update={"status": ResolutionStatus.UNAVAILABLE},
    )

    result = replace_observation(normalized, FIELD, modified)

    with pytest.raises(
        CollectionError,
        match="Normalized observation state is inconsistent",
    ):
        build_normalized_configuration(result)


def test_inconsistent_value_rejected(normalized):
    observation = get_observation(normalized, FIELD)

    modified = observation.model_copy(
        update={"resolved_value": 8},
    )

    result = replace_observation(normalized, FIELD, modified)

    with pytest.raises(
        CollectionError,
        match="Normalized observation state is inconsistent",
    ):
        build_normalized_configuration(result)


def test_inconsistent_value_type_rejected(normalized):
    field = "password_policy.complexity_enabled"

    observation = get_observation(normalized, field)

    modified = observation.model_copy(
        update={"resolved_value": 1},
    )

    result = replace_observation(normalized, field, modified)

    with pytest.raises(
        CollectionError,
        match="Normalized observation state is inconsistent",
    ):
        build_normalized_configuration(result)


def test_missing_resolved_value_rejected(normalized):
    observation = get_observation(normalized, FIELD)

    modified = observation.model_copy(
        update={"resolved_value": None},
    )

    result = replace_observation(normalized, FIELD, modified)

    with pytest.raises(
        CollectionError,
        match="Normalized observation state is inconsistent",
    ):
        build_normalized_configuration(result)


@pytest.mark.parametrize(
    ("field_path", "value"),
    [
        (FIELD, -1),
        (FIELD, "14"),
        (FIELD, True),
        ("password_policy.complexity_enabled", 1),
        ("account_lockout_policy.lockout_threshold", 1000),
    ],
)
def test_invalid_configuration_values(field_path, value):
    result = make_synthetic_result(field_path, value)

    with pytest.raises(
        CollectionError,
        match="Reconstructed configuration failed schema validation",
    ):
        build_normalized_configuration(result)


def test_manual_attestation_references_not_invented():
    result = make_synthetic_result(
        "account_governance.ownership_documented",
        True,
    )

    configuration = build_normalized_configuration(result)

    assert configuration.account_governance.ownership_documented is True
    assert configuration.account_governance.evidence_references == {}


def test_normalization_input_unchanged(normalized):
    original = normalized.model_dump_json()

    build_normalized_configuration(normalized)

    assert normalized.model_dump_json() == original


def test_reconstruction_repeatable(normalized):
    first = build_normalized_configuration(normalized)
    second = build_normalized_configuration(normalized)

    assert first == second


def test_reconstruction_json_roundtrip(normalized):
    original = build_normalized_configuration(normalized)

    restored = DomainConfiguration.model_validate_json(
        original.model_dump_json()
    )

    assert restored == original


def test_reconstruction_independent_of_observation_order(normalized):
    reversed_result = normalized.model_copy(
        update={
            "observations": tuple(
                reversed(normalized.observations)
            ),
        },
    )

    assert (
        build_normalized_configuration(normalized)
        == build_normalized_configuration(reversed_result)
    )
