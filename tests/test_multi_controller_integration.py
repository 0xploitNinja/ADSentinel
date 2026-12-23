import json
from pathlib import Path

import pytest

from adsentinel.collectors.assessment_orchestrator import (
    assess_scoped_collections,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.integrity import fingerprint_evidence
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.models import Status

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"

WINDOWS_FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "windows_security_policy.inf"
)


def scoped(collection, scope_type, controller_id=None):
    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=scope_type,
            domain=DOMAIN,
            controller_id=controller_id,
        ),
        collection=collection,
    )


def linux_evidence(
    tmp_path,
    filename,
    settings,
    scope_type,
    controller_id=None,
):
    path = tmp_path / filename

    path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "domain": DOMAIN,
                **settings,
            }
        ),
        encoding="utf-8",
    )

    collection = LinuxCollector().collect(
        path,
        domain=DOMAIN,
    )

    return scoped(
        collection,
        scope_type,
        controller_id,
    )


@pytest.fixture
def domain_evidence():
    collection = WindowsCollector().collect(
        WINDOWS_FIXTURE,
        domain=DOMAIN,
    )

    return scoped(collection, ScopeType.DOMAIN)


@pytest.fixture
def dc01_evidence(tmp_path):
    return linux_evidence(
        tmp_path,
        "dc01.json",
        {
            "authentication": {
                "ldap_signing_enforced": True,
                "ldap_channel_binding_enforced": True,
                "smb_signing_required": True,
                "smbv1_enabled": False,
            }
        },
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )


@pytest.fixture
def dc02_evidence(tmp_path):
    return linux_evidence(
        tmp_path,
        "dc02.json",
        {
            "authentication": {
                "ldap_signing_enforced": False,
                "ldap_channel_binding_enforced": True,
                "smb_signing_required": True,
                "smbv1_enabled": False,
            }
        },
        ScopeType.DOMAIN_CONTROLLER,
        DC02,
    )


def assess(*collections):
    return assess_scoped_collections(
        collections,
        domain=DOMAIN,
    )


def finding(assessment, control_id):
    return next(
        item
        for item in assessment.assessment.findings
        if item.finding_id == control_id
    )


def controllers(result):
    return {
        item.controller_id: item
        for item in result.aggregation.controller_assessments
    }


def test_cross_platform_pipeline(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    result = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    assert result.aggregation.scope_count == 3
    assert result.aggregation.controller_count == 2
    assert result.aggregation.total_checks == 450
    assert result.normalization.total_conflicts == 0


def test_domain_policy_assessment(domain_evidence):
    result = assess(domain_evidence)

    item = finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    )

    assert item.status == Status.PASS
    assert item.observed_value == 14


def test_controller_isolation(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    result = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    results = controllers(result)

    assert finding(
        results[DC01],
        "ADS-AUTH-001",
    ).status == Status.PASS

    assert finding(
        results[DC02],
        "ADS-AUTH-001",
    ).status == Status.FAIL


def test_domain_controls_excluded_from_controllers(
    dc01_evidence,
):
    result = assess(dc01_evidence)

    assert finding(
        controllers(result)[DC01],
        "ADS-PWD-001",
    ).status == Status.NOT_APPLICABLE


def test_controller_controls_excluded_from_domain(
    domain_evidence,
):
    result = assess(domain_evidence)

    assert finding(
        result.aggregation.domain_assessment,
        "ADS-AUTH-001",
    ).status == Status.NOT_APPLICABLE


def test_matching_cross_platform_evidence(
    tmp_path,
    domain_evidence,
):
    matching = linux_evidence(
        tmp_path,
        "matching.json",
        {
            "password_policy": {
                "minimum_password_length": 14,
            }
        },
        ScopeType.DOMAIN,
    )

    result = assess(domain_evidence, matching)

    assert result.normalization.total_conflicts == 0

    assert finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    ).status == Status.PASS


def test_conflicting_cross_platform_evidence(
    tmp_path,
    domain_evidence,
    dc01_evidence,
):
    conflicting = linux_evidence(
        tmp_path,
        "conflicting.json",
        {
            "password_policy": {
                "minimum_password_length": 8,
            }
        },
        ScopeType.DOMAIN,
    )

    result = assess(
        domain_evidence,
        conflicting,
        dc01_evidence,
    )

    assert result.normalization.total_conflicts == 1

    assert finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    ).status == Status.NOT_ASSESSED

    assert finding(
        controllers(result)[DC01],
        "ADS-AUTH-001",
    ).status == Status.PASS

    assert not result.is_complete


def test_unknown_evidence_isolated(
    tmp_path,
    domain_evidence,
):
    unknown = linux_evidence(
        tmp_path,
        "unknown.json",
        {
            "password_policy": {
                "minimum_password_length": 4,
            }
        },
        ScopeType.UNKNOWN,
    )

    result = assess(domain_evidence, unknown)

    assert result.aggregation.unknown_collection_count == 1
    assert result.aggregation.scope_count == 1

    assert finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    ).observed_value == 14

    assert not result.is_complete


def test_windows_evidence_fingerprint(domain_evidence):
    evidence = domain_evidence.collection.evidence[0]

    assert evidence.sha256 == fingerprint_evidence(
        WINDOWS_FIXTURE.read_bytes()
    )


def test_collection_provenance_preserved(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    result = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    expected = {
        domain_evidence.collection_id,
        dc01_evidence.collection_id,
        dc02_evidence.collection_id,
    }

    actual = {
        collection_id
        for item in result.normalization.results
        for collection_id in item.collection_ids
    }

    assert actual == expected


def test_duplicate_evidence_rejected(domain_evidence):
    with pytest.raises(CollectionError):
        assess(domain_evidence, domain_evidence)


def test_aggregate_failure_preserved(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    result = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    assert result.aggregation.failed_checks == 1

    assert result.aggregation.control_pass_rate < 100.0
    assert not result.is_complete


def test_status_accounting(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    result = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    aggregation = result.aggregation

    assert sum(
        aggregation.status_counts.values()
    ) == aggregation.total_checks

    assert aggregation.assessed_checks == (
        aggregation.passed_checks
        + aggregation.failed_checks
    )

    assert aggregation.applicable_checks == (
        aggregation.total_checks
        - aggregation.status_counts[
            Status.NOT_APPLICABLE.value
        ]
    )


def test_source_evidence_remains_unchanged(
    domain_evidence,
    dc01_evidence,
):
    original_file = WINDOWS_FIXTURE.read_bytes()
    original_collection = dc01_evidence.model_dump_json()

    assess(domain_evidence, dc01_evidence)

    assert WINDOWS_FIXTURE.read_bytes() == original_file

    assert dc01_evidence.model_dump_json() == (
        original_collection
    )


def test_input_order_independence(
    domain_evidence,
    dc01_evidence,
    dc02_evidence,
):
    first = assess(
        domain_evidence,
        dc01_evidence,
        dc02_evidence,
    )

    second = assess(
        dc02_evidence,
        dc01_evidence,
        domain_evidence,
    )

    assert first.aggregation.status_counts == (
        second.aggregation.status_counts
    )

    assert first.aggregation.control_pass_rate == (
        second.aggregation.control_pass_rate
    )

    assert first.aggregation.assessment_completeness == (
        second.aggregation.assessment_completeness
    )
