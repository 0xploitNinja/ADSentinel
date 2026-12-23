from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.models import CollectionStatus
from adsentinel.collectors.observation_extractor import (
    extract_observations,
)
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.configuration import (
    AccountGovernancePolicy,
    DomainConfiguration,
    PasswordPolicy,
)

DOMAIN = "lab.example.com"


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


def test_windows_observation_count(windows_collection):
    observations = extract_observations(windows_collection)

    assert len(observations) == 9


def test_linux_observation_count(linux_collection):
    observations = extract_observations(linux_collection)

    assert len(observations) == 4


def test_observation_values(windows_collection):
    observations = extract_observations(windows_collection)

    values = {
        observation.field_path: observation.value
        for observation in observations
    }

    assert values["password_policy.minimum_password_length"] == 14
    assert values["password_policy.password_history_count"] == 24
    assert values["password_policy.complexity_enabled"] is True
    assert values["password_policy.reversible_encryption_enabled"] is False
    assert values["account_lockout_policy.lockout_threshold"] == 10


def test_evidence_provenance(windows_collection):
    observations = extract_observations(windows_collection)

    for observation in observations:
        assert observation.collection_id == windows_collection.collection_id
        assert observation.collector_id == windows_collection.collector_id
        assert observation.evidence_id == windows_collection.evidence[0].evidence_id


def test_deterministic_ordering(windows_collection):
    observations = extract_observations(windows_collection)

    paths = [
        observation.field_path
        for observation in observations
    ]

    assert paths == sorted(paths)


def test_observations_returned_as_tuple(windows_collection):
    assert isinstance(
        extract_observations(windows_collection),
        tuple,
    )


def test_boolean_false_preserved(linux_collection):
    observations = extract_observations(linux_collection)

    observation = next(
        observation
        for observation in observations
        if observation.field_path
        == "password_policy.reversible_encryption_enabled"
    )

    assert observation.value is False


def test_integer_zero_preserved(linux_collection):
    configuration = DomainConfiguration(
        domain=DOMAIN,
        password_policy=PasswordPolicy(
            password_history_count=0,
        ),
    )

    collection = linux_collection.model_copy(
        update={"configuration": configuration},
    )

    observations = extract_observations(collection)

    assert len(observations) == 1
    assert observations[0].value == 0
    assert type(observations[0].value) is int


def test_missing_values_excluded(linux_collection):
    configuration = DomainConfiguration(
        domain=DOMAIN,
        password_policy=PasswordPolicy(
            minimum_password_length=14,
        ),
    )

    collection = linux_collection.model_copy(
        update={"configuration": configuration},
    )

    observations = extract_observations(collection)

    assert len(observations) == 1
    assert observations[0].field_path == (
        "password_policy.minimum_password_length"
    )


def test_empty_configuration(linux_collection):
    collection = linux_collection.model_copy(
        update={
            "configuration": DomainConfiguration(
                domain=DOMAIN,
            ),
        },
    )

    assert extract_observations(collection) == ()


def test_metadata_excluded(linux_collection):
    observations = extract_observations(linux_collection)

    paths = {
        observation.field_path
        for observation in observations
    }

    assert "domain" not in paths
    assert "schema_version" not in paths


def test_attestation_references_excluded(linux_collection):
    configuration = DomainConfiguration(
        domain=DOMAIN,
        account_governance=AccountGovernancePolicy(
            ownership_documented=True,
            evidence_references={
                "ownership_documented": "LAB-EVIDENCE-001",
            },
        ),
    )

    collection = linux_collection.model_copy(
        update={"configuration": configuration},
    )

    observations = extract_observations(collection)

    assert len(observations) == 1
    assert observations[0].field_path == (
        "account_governance.ownership_documented"
    )
    assert observations[0].value is True


def test_missing_evidence_rejected(linux_collection):
    collection = linux_collection.model_copy(
        update={"evidence": []},
    )

    with pytest.raises(
        CollectionError,
        match="requires exactly one evidence record",
    ):
        extract_observations(collection)


def test_multiple_evidence_records_rejected(linux_collection):
    evidence = linux_collection.evidence[0]

    collection = linux_collection.model_copy(
        update={"evidence": [evidence, evidence]},
    )

    with pytest.raises(
        CollectionError,
        match="requires exactly one evidence record",
    ):
        extract_observations(collection)


def test_collector_identity_mismatch(linux_collection):
    evidence = linux_collection.evidence[0].model_copy(
        update={"collector_id": "ADS-COL-OTHER"},
    )

    collection = linux_collection.model_copy(
        update={"evidence": [evidence]},
    )

    with pytest.raises(
        CollectionError,
        match="Evidence collector identity is inconsistent",
    ):
        extract_observations(collection)


@pytest.mark.parametrize(
    "status",
    [
        CollectionStatus.SUCCESS,
        CollectionStatus.PARTIAL,
    ],
)
def test_accepted_evidence_status(linux_collection, status):
    evidence = linux_collection.evidence[0].model_copy(
        update={"status": status},
    )

    collection = linux_collection.model_copy(
        update={"evidence": [evidence]},
    )

    assert len(extract_observations(collection)) == 4


@pytest.mark.parametrize(
    "status",
    [
        CollectionStatus.UNAVAILABLE,
        CollectionStatus.ERROR,
    ],
)
def test_rejected_evidence_status(linux_collection, status):
    evidence = linux_collection.evidence[0].model_copy(
        update={"status": status},
    )

    collection = linux_collection.model_copy(
        update={"evidence": [evidence]},
    )

    with pytest.raises(
        CollectionError,
        match="Evidence is unavailable",
    ):
        extract_observations(collection)


def test_unexpected_section_format(linux_collection, monkeypatch):
    def invalid_dump(self, **kwargs):
        return {"password_policy": "invalid"}

    monkeypatch.setattr(
        DomainConfiguration,
        "model_dump",
        invalid_dump,
    )

    with pytest.raises(
        CollectionError,
        match="Unexpected configuration section format",
    ):
        extract_observations(linux_collection)


@pytest.mark.parametrize("value", [[], {}, 1.5])
def test_unsupported_observation_type(
    linux_collection,
    monkeypatch,
    value,
):
    def invalid_dump(self, **kwargs):
        return {
            "password_policy": {
                "minimum_password_length": value,
            },
        }

    monkeypatch.setattr(
        DomainConfiguration,
        "model_dump",
        invalid_dump,
    )

    with pytest.raises(
        CollectionError,
        match="Unsupported configuration observation type",
    ):
        extract_observations(linux_collection)


def test_explicit_none_ignored(linux_collection, monkeypatch):
    def synthetic_dump(self, **kwargs):
        return {
            "password_policy": {
                "minimum_password_length": None,
                "password_history_count": 24,
            },
        }

    monkeypatch.setattr(
        DomainConfiguration,
        "model_dump",
        synthetic_dump,
    )

    observations = extract_observations(linux_collection)

    assert len(observations) == 1
    assert observations[0].value == 24


def test_collection_remains_unchanged(linux_collection):
    original = linux_collection.model_dump_json()

    extract_observations(linux_collection)

    assert linux_collection.model_dump_json() == original


def test_repeatable_extraction(windows_collection):
    first = extract_observations(windows_collection)
    second = extract_observations(windows_collection)

    assert first == second
