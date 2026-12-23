import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.file_import import load_configuration
from adsentinel.compliance.loader import (
    MAX_CATALOG_SIZE,
    ComplianceCatalogError,
    load_catalog,
    load_default_catalog,
    parse_catalog,
)
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.compliance.models import ComplianceCatalog
from adsentinel.core.models import AssessmentResult
from adsentinel.core.registry import build_engine

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def catalog_data():
    return {
        "schema_version": "1.0",
        "catalog_version": "test-1.0",
        "mappings": {
            "ADS-PWD-001": [
                {
                    "framework": "NIST SP 800-53 Rev. 5",
                    "control_id": "TEST-001",
                    "description": "Synthetic test mapping.",
                    "relationship": "supporting",
                    "source": "Synthetic test fixture",
                }
            ]
        },
    }


@pytest.fixture
def catalog(catalog_data):
    return ComplianceCatalog.model_validate(catalog_data)


@pytest.fixture
def assessment():
    config = load_configuration(
        FIXTURES / "audit_logging_configuration.json"
    )

    return build_engine().run(
        config.domain,
        config.assessment_data(),
    )


def test_default_catalog():
    catalog = load_default_catalog()

    assert catalog.schema_version == "1.0"
    assert catalog.catalog_version == "1.0.0-draft"


def test_valid_catalog(catalog):
    assert len(catalog.mappings) == 1


def test_catalog_file_loading(catalog_data, tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog_data))

    catalog = load_catalog(path)

    assert catalog.catalog_version == "test-1.0"


def test_invalid_extension(tmp_path):
    with pytest.raises(ComplianceCatalogError):
        load_catalog(tmp_path / "catalog.txt")


def test_missing_catalog(tmp_path):
    with pytest.raises(ComplianceCatalogError):
        load_catalog(tmp_path / "missing.json")


def test_invalid_json():
    with pytest.raises(ComplianceCatalogError):
        parse_catalog(b"invalid-json")


def test_oversized_catalog():
    with pytest.raises(ComplianceCatalogError):
        parse_catalog(b"x" * (MAX_CATALOG_SIZE + 1))


def test_unknown_catalog_field(catalog_data):
    catalog_data["unexpected"] = True

    with pytest.raises(ValidationError):
        ComplianceCatalog.model_validate(catalog_data)


def test_invalid_framework(catalog_data):
    catalog_data["mappings"]["ADS-PWD-001"][0][
        "framework"
    ] = "Unknown Framework"

    with pytest.raises(ValidationError):
        ComplianceCatalog.model_validate(catalog_data)


def test_invalid_relationship(catalog_data):
    catalog_data["mappings"]["ADS-PWD-001"][0][
        "relationship"
    ] = "certified"

    with pytest.raises(ValidationError):
        ComplianceCatalog.model_validate(catalog_data)


def test_duplicate_reference(catalog_data):
    references = catalog_data["mappings"]["ADS-PWD-001"]

    references.append(references[0].copy())

    with pytest.raises(ValidationError):
        ComplianceCatalog.model_validate(catalog_data)


def test_invalid_finding_identifier(catalog_data):
    catalog_data["mappings"]["INVALID"] = []

    with pytest.raises(ValidationError):
        ComplianceCatalog.model_validate(catalog_data)


def test_reference_lookup(catalog):
    mapper = ComplianceMapper(catalog)

    references = mapper.get_references("ADS-PWD-001")

    assert len(references) == 1
    assert references[0].control_id == "TEST-001"


def test_unmapped_control(catalog):
    mapper = ComplianceMapper(catalog)

    assert mapper.get_references("ADS-UNKNOWN-001") == []


def test_assessment_enrichment(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    result = mapper.enrich(assessment)

    finding = next(
        finding
        for finding in result.findings
        if finding.finding_id == "ADS-PWD-001"
    )

    assert len(finding.compliance) == 1
    assert finding.compliance[0].control_id == "TEST-001"


def test_original_assessment_unchanged(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    original = assessment.model_dump()

    mapper.enrich(assessment)

    assert assessment.model_dump() == original


def test_enrichment_idempotency(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    first = mapper.enrich(assessment)
    second = mapper.enrich(first)

    assert first.model_dump() == second.model_dump()


def test_assessment_metrics_preserved(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    result = mapper.enrich(assessment)

    assert result.total_checks == assessment.total_checks
    assert result.passed_checks == assessment.passed_checks
    assert result.failed_checks == assessment.failed_checks
    assert result.security_score == assessment.security_score
    assert (
        result.assessment_completeness
        == assessment.assessment_completeness
    )


def test_mapping_summary(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    summary = mapper.summarize(assessment)

    assert summary["total_controls"] == 150
    assert summary["mapped_controls"] == 1
    assert summary["unmapped_controls"] == 149
    assert summary["mapping_coverage"] == 0.67


def test_framework_summary(catalog, assessment):
    mapper = ComplianceMapper(catalog)

    summary = mapper.summarize(assessment)

    assert summary["frameworks"] == {
        "NIST SP 800-53 Rev. 5": 1
    }


def test_empty_assessment(catalog):
    mapper = ComplianceMapper(catalog)

    result = AssessmentResult(
        assessment_id="empty-test",
        domain="lab.example.com",
    )

    summary = mapper.summarize(result)

    assert summary["total_controls"] == 0
    assert summary["mapping_coverage"] is None


def test_empty_catalog(assessment):
    mapper = ComplianceMapper(
        ComplianceCatalog(catalog_version="empty-test")
    )

    summary = mapper.summarize(assessment)

    assert summary["mapped_controls"] == 0
    assert summary["unmapped_controls"] == 150
    assert summary["mapping_coverage"] == 0.0
