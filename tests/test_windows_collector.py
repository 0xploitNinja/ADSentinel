from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError, Collector
from adsentinel.collectors.integrity import (
    fingerprint_evidence,
    verify_fingerprint,
)
from adsentinel.collectors.models import (
    CollectionStatus,
    EvidenceSource,
)
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.collectors.windows_normalizer import (
    normalize_boolean,
    normalize_windows_policy,
)

FIXTURE = Path("tests/fixtures/windows_security_policy.inf")
DOMAIN = "lab.example.com"


def test_collector_interface():
    collector = WindowsCollector()

    assert isinstance(collector, Collector)
    assert collector.collector_id == "ADS-COL-WIN"


def test_validate_valid_source():
    WindowsCollector().validate_source(FIXTURE)


def test_validate_missing_source(tmp_path):
    with pytest.raises(CollectionError):
        WindowsCollector().validate_source(
            tmp_path / "missing.inf"
        )


def test_collect_valid_policy():
    result = WindowsCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    config = result.configuration

    assert config.domain == DOMAIN
    assert config.password_policy.minimum_password_length == 14
    assert config.password_policy.password_history_count == 24
    assert config.password_policy.complexity_enabled is True
    assert config.password_policy.reversible_encryption_enabled is False

    assert config.account_lockout_policy.lockout_threshold == 10
    assert config.account_lockout_policy.lockout_duration_minutes == 15
    assert config.account_lockout_policy.reset_counter_minutes == 15

    assert config.password_age_policy.minimum_password_age_days == 1
    assert config.password_age_policy.maximum_password_age_days == 90


def test_evidence_provenance():
    result = WindowsCollector().collect(
        FIXTURE,
        domain=DOMAIN,
    )

    assert len(result.evidence) == 1

    evidence = result.evidence[0]

    assert evidence.source == EvidenceSource.WINDOWS_EXPORT
    assert evidence.status == CollectionStatus.PARTIAL
    assert evidence.collector_id == result.collector_id
    assert evidence.sha256 == fingerprint_evidence(
        FIXTURE.read_bytes()
    )

    assert evidence.recorded_at.utcoffset().total_seconds() == 0
    assert evidence.limitations
    assert result.warnings


def test_unavailable_sections_preserved():
    result = WindowsCollector().collect(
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


def test_partial_policy(tmp_path):
    source = tmp_path / "partial.inf"

    source.write_text(
        "[System Access]\n"
        "MinimumPasswordLength = 14\n",
        encoding="utf-8",
    )

    result = WindowsCollector().collect(
        source,
        domain=DOMAIN,
    )

    assert result.configuration.password_policy.minimum_password_length == 14
    assert result.configuration.password_policy.complexity_enabled is None

    assert any(
        "Missing policy settings:" in warning
        for warning in result.warnings
    )


def test_empty_policy_rejected(tmp_path):
    source = tmp_path / "empty.inf"

    source.write_text(
        "[System Access]\n",
        encoding="utf-8",
    )

    with pytest.raises(CollectionError):
        WindowsCollector().collect(
            source,
            domain=DOMAIN,
        )


def test_utf16_collection(tmp_path):
    source = tmp_path / "unicode.inf"

    source.write_text(
        "[System Access]\n"
        "MinimumPasswordLength = 14\n",
        encoding="utf-16",
    )

    result = WindowsCollector().collect(
        source,
        domain=DOMAIN,
    )

    assert result.configuration.password_policy.minimum_password_length == 14
    assert result.evidence[0].sha256 == fingerprint_evidence(
        source.read_bytes()
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, False), (1, True), (None, None)],
)
def test_boolean_normalization(value, expected):
    settings = {} if value is None else {"Setting": value}

    assert normalize_boolean(
        settings,
        "Setting",
    ) is expected


@pytest.mark.parametrize(
    "value",
    [-1, 2, 100, True, "1"],
)
def test_invalid_boolean_rejected(value):
    with pytest.raises(CollectionError):
        normalize_boolean(
            {"Setting": value},
            "Setting",
        )


@pytest.mark.parametrize(
    "settings",
    [
        {"MinimumPasswordLength": -1},
        {"PasswordHistorySize": -1},
        {"LockoutBadCount": 1000},
        {"LockoutDuration": -1},
        {"MinimumPasswordAge": -1},
        {"MaximumPasswordAge": -1},
    ],
)
def test_invalid_policy_values(settings):
    with pytest.raises(CollectionError):
        normalize_windows_policy(
            settings,
            domain=DOMAIN,
        )


def test_invalid_domain():
    with pytest.raises(CollectionError):
        normalize_windows_policy(
            {},
            domain="",
        )


def test_fingerprint_known_value():
    assert fingerprint_evidence(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_valid_fingerprint():
    content = b"synthetic evidence"

    assert verify_fingerprint(
        content,
        fingerprint_evidence(content),
    )


def test_modified_evidence():
    assert not verify_fingerprint(
        b"modified",
        fingerprint_evidence(b"original"),
    )


@pytest.mark.parametrize(
    "fingerprint",
    ["", "invalid", "g" * 64, "A" * 64],
)
def test_invalid_fingerprint(fingerprint):
    assert not verify_fingerprint(
        b"evidence",
        fingerprint,
    )


def test_unique_collection_identifiers():
    collector = WindowsCollector()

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
