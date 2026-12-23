from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError, Collector
from adsentinel.collectors.integrity import (
    fingerprint_evidence,
    verify_fingerprint,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.models import (
    CollectionStatus,
    EvidenceSource,
)

FIXTURE = Path("tests/fixtures/domain_configuration.json")
DOMAIN = "lab.example.com"


def test_collector_interface():
    collector = LinuxCollector()

    assert isinstance(collector, Collector)
    assert collector.collector_id == "ADS-COL-LNX"


def test_validate_valid_source():
    LinuxCollector().validate_source(FIXTURE)


def test_validate_missing_source(tmp_path):
    with pytest.raises(CollectionError):
        LinuxCollector().validate_source(
            tmp_path / "missing.json"
        )


def test_validate_invalid_source(tmp_path):
    source = tmp_path / "invalid.json"
    source.write_bytes(b"invalid JSON")

    with pytest.raises(CollectionError):
        LinuxCollector().validate_source(source)


def test_collect_valid_evidence():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    config = result.configuration

    assert config.domain == DOMAIN
    assert config.password_policy.minimum_password_length == 14
    assert config.password_policy.password_history_count == 24
    assert config.password_policy.complexity_enabled is True
    assert config.password_policy.reversible_encryption_enabled is False


def test_evidence_provenance():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    assert len(result.evidence) == 1

    evidence = result.evidence[0]

    assert evidence.source == EvidenceSource.LINUX_EXPORT
    assert evidence.status == CollectionStatus.PARTIAL
    assert evidence.collector_id == result.collector_id
    assert evidence.sha256 == fingerprint_evidence(
        FIXTURE.read_bytes()
    )

    assert evidence.recorded_at.utcoffset().total_seconds() == 0
    assert evidence.limitations
    assert result.warnings == evidence.limitations


def test_evidence_integrity():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    assert verify_fingerprint(
        FIXTURE.read_bytes(),
        result.evidence[0].sha256,
    )


def test_domain_mismatch():
    with pytest.raises(
        CollectionError,
        match="Evidence domain does not match assessment scope",
    ):
        LinuxCollector().collect(
            FIXTURE,
            domain="different.example.com",
        )


@pytest.mark.parametrize(
    "domain",
    [
        "LAB.EXAMPLE.COM",
        "Lab.Example.Com",
        "lab.EXAMPLE.com",
    ],
)
def test_case_insensitive_domain_matching(domain):
    result = LinuxCollector().collect(
        FIXTURE,
        domain=domain,
    )

    assert result.configuration.domain == DOMAIN


def test_empty_requested_domain():
    with pytest.raises(CollectionError):
        LinuxCollector().collect(
            FIXTURE,
            domain="",
        )


def test_missing_configuration_preserved():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    config = result.configuration

    assert config.account_governance is None
    assert config.privileged_access is None
    assert config.service_accounts is None
    assert config.authentication is None
    assert config.domain_controller is None
    assert config.group_policy is None
    assert config.audit_logging is None


def test_minimal_evidence(tmp_path):
    source = tmp_path / "minimal.json"

    source.write_bytes(
        b'{"domain": "lab.example.com"}'
    )

    result = LinuxCollector().collect(
        source,
        domain=DOMAIN,
    )

    assert result.configuration.password_policy is None
    assert result.evidence[0].status == CollectionStatus.PARTIAL


def test_collect_invalid_json(tmp_path):
    source = tmp_path / "invalid.json"
    source.write_bytes(b"invalid JSON")

    with pytest.raises(CollectionError):
        LinuxCollector().collect(
            source,
            domain=DOMAIN,
        )


def test_collect_missing_file(tmp_path):
    with pytest.raises(CollectionError):
        LinuxCollector().collect(
            tmp_path / "missing.json",
            domain=DOMAIN,
        )


def test_collect_unsupported_extension(tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_bytes(FIXTURE.read_bytes())

    with pytest.raises(CollectionError):
        LinuxCollector().collect(
            source,
            domain=DOMAIN,
        )


def test_unique_collection_identifiers():
    collector = LinuxCollector()

    first = collector.collect(FIXTURE, domain=DOMAIN)
    second = collector.collect(FIXTURE, domain=DOMAIN)

    assert first.collection_id != second.collection_id

    assert (
        first.evidence[0].evidence_id
        != second.evidence[0].evidence_id
    )

    assert (
        first.evidence[0].sha256
        == second.evidence[0].sha256
    )


def test_collection_does_not_modify_source(tmp_path):
    source = tmp_path / "evidence.json"
    original = FIXTURE.read_bytes()

    source.write_bytes(original)

    LinuxCollector().collect(
        source,
        domain=DOMAIN,
    )

    assert source.read_bytes() == original


def test_warnings_are_independent():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    result.warnings.append("Synthetic test warning.")

    assert (
        "Synthetic test warning."
        not in result.evidence[0].limitations
    )


def test_collection_serialization():
    result = LinuxCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    serialized = result.model_dump(mode="json")

    assert serialized["collector_id"] == "ADS-COL-LNX"
    assert serialized["configuration"]["domain"] == DOMAIN
    assert serialized["evidence"][0]["source"] == "linux_export"
    assert serialized["evidence"][0]["status"] == "Partial"
