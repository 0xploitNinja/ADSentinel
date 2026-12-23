import hashlib
import json
from pathlib import Path

import pytest

from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.reporting.scoped_html_report import (
    generate_scoped_html_report,
)
from adsentinel.reporting.scoped_json_report import (
    export_scoped_json_report,
    generate_scoped_json_report,
)

ROOT = Path(__file__).resolve().parents[1]

MANIFEST = ROOT / "examples/collection_manifest.json"

FIXTURES = {
    "windows_export": ROOT / "tests/fixtures/windows_security_policy.inf",
    "linux_export": ROOT / "tests/fixtures/domain_configuration.json",
}


@pytest.fixture
def assessment():
    return execute_manifest(
        load_collection_manifest(MANIFEST)
    )


@pytest.fixture
def scope(assessment):
    result = assessment.normalization.domain_result
    assert result is not None
    return result


def test_collection_provenance_retained(scope):
    assert len(scope.provenance) == 2


def test_collection_ids_preserved(scope):
    assert {
        item.collection_id
        for item in scope.provenance
    } == set(scope.collection_ids)


def test_collector_identity_preserved(scope):
    assert {
        item.collector_id
        for item in scope.provenance
    } == {"ADS-COL-WIN", "ADS-COL-LNX"}


def test_collection_timestamps_preserved(scope):
    for item in scope.provenance:
        assert item.timestamp.tzinfo is not None


def test_evidence_timestamps_preserved(scope):
    for item in scope.provenance:
        for evidence in item.evidence:
            assert evidence.recorded_at.tzinfo is not None


def test_collection_warnings_preserved(scope):
    for item in scope.provenance:
        assert item.warnings


def test_evidence_limitations_preserved(scope):
    for item in scope.provenance:
        for evidence in item.evidence:
            assert evidence.limitations


def test_evidence_status_preserved(scope):
    for item in scope.provenance:
        for evidence in item.evidence:
            assert evidence.status.value == "Partial"


@pytest.mark.parametrize(
    "source",
    ["windows_export", "linux_export"],
)
def test_fingerprint_matches_original(scope, source):
    expected = hashlib.sha256(
        FIXTURES[source].read_bytes()
    ).hexdigest()

    evidence = [
        record
        for item in scope.provenance
        for record in item.evidence
        if record.source.value == source
    ]

    assert len(evidence) == 1
    assert evidence[0].sha256 == expected


def test_observation_references_resolve(scope):
    references = {
        (
            item.collection_id,
            evidence.evidence_id,
            item.collector_id,
        )
        for item in scope.provenance
        for evidence in item.evidence
    }

    verified = 0

    for observation in scope.normalization.observations:
        for evidence in observation.observations:
            assert (
                evidence.collection_id,
                evidence.evidence_id,
                evidence.collector_id,
            ) in references

            verified += 1

    assert verified == 13


def test_json_provenance_retained(assessment):
    report = generate_scoped_json_report(assessment)

    provenance = (
        report["scopes"][0]["normalization"]["provenance"]
    )

    assert len(provenance) == 2

    for collection in provenance:
        assert collection["collection_id"]
        assert collection["collector_id"]
        assert collection["timestamp"]
        assert collection["warnings"]
        assert collection["evidence"]


def test_json_fingerprints_preserved(assessment):
    report = generate_scoped_json_report(assessment)

    provenance = (
        report["scopes"][0]["normalization"]["provenance"]
    )

    for collection in provenance:
        for evidence in collection["evidence"]:
            expected = hashlib.sha256(
                FIXTURES[evidence["source"]].read_bytes()
            ).hexdigest()

            assert evidence["sha256"] == expected


def test_json_provenance_export(assessment, tmp_path):
    output = tmp_path / "provenance.json"

    export_scoped_json_report(assessment, output)

    report = json.loads(
        output.read_text(encoding="utf-8")
    )

    assert len(
        report["scopes"][0]["normalization"]["provenance"]
    ) == 2


def test_html_provenance_sections(assessment):
    content = generate_scoped_html_report(assessment)

    sections = [
        "Evidence Provenance",
        "SHA-256 Fingerprint",
        "Collection Timestamp",
        "Evidence Limitations",
        "Collection Warnings",
    ]

    for section in sections:
        assert section in content


def test_html_fingerprints_preserved(assessment):
    content = generate_scoped_html_report(assessment)

    for fixture in FIXTURES.values():
        expected = hashlib.sha256(
            fixture.read_bytes()
        ).hexdigest()

        assert expected in content


def test_html_evidence_references(assessment, scope):
    content = generate_scoped_html_report(assessment)

    for collection in scope.provenance:
        assert collection.collection_id in content

        for evidence in collection.evidence:
            assert evidence.evidence_id in content


def test_html_provenance_escaping(assessment, scope):
    evidence = scope.provenance[0].evidence[0]

    original = evidence.description

    try:
        evidence.description = "<b>PROVENANCE-MARKER</b>"

        content = generate_scoped_html_report(assessment)

        assert "<b>PROVENANCE-MARKER</b>" not in content
        assert "&lt;b&gt;PROVENANCE-MARKER&lt;/b&gt;" in content

    finally:
        evidence.description = original


def test_html_security_policy_preserved(assessment):
    content = generate_scoped_html_report(assessment)

    assert "Content-Security-Policy" in content
    assert "default-src 'none'" in content
    assert "<script" not in content.lower()


def test_authenticity_limitation(assessment):
    report = generate_scoped_json_report(assessment)

    assert any(
        "authenticity" in limitation.lower()
        for limitation in report["limitations"]
    )


def test_assessment_metrics_unchanged(assessment):
    summary = generate_scoped_json_report(
        assessment
    )["summary"]

    assert summary["total_control_instances"] == 150
    assert summary["applicable_control_instances"] == 136
    assert summary["assessed_control_instances"] == 9
    assert summary["passed"] == 9
    assert summary["failed"] == 0
    assert summary["control_pass_rate"] == 100
    assert summary["assessment_completeness"] == 6.62
    assert not summary["is_complete"]

    assert summary["status_counts"] == {
        "Pass": 9,
        "Fail": 0,
        "Not Assessed": 127,
        "Not Applicable": 14,
        "Error": 0,
    }

    assert summary["evidence_conflicts"] == 0
    assert summary["unknown_evidence_sources"] == 0
    assert summary["unclassified_control_count"] == 0
