from collections import Counter
from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.compliance.loader import load_default_catalog
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine

CONTROL_IDS = tuple(
    f"ADS-CS-{number:03d}"
    for number in range(1, 16)
)

EXPECTED_COVERAGE = {
    "NIST SP 800-53 Rev. 5": 15,
    "ISO/IEC 27001:2022": 15,
    "PCI DSS v4.0.1": 6,
}

EXPECTED_ENTRIES = {
    "NIST SP 800-53 Rev. 5": 22,
    "ISO/IEC 27001:2022": 19,
    "PCI DSS v4.0.1": 8,
}

EXPECTED_PCI_MAPPED = {
    "ADS-CS-002",
    "ADS-CS-003",
    "ADS-CS-005",
    "ADS-CS-006",
    "ADS-CS-010",
    "ADS-CS-013",
}

FIXTURE = Path(
    "tests/fixtures/certificate_services_configuration.json"
)


@pytest.fixture
def catalog():
    return load_default_catalog()


@pytest.fixture
def mapper(catalog):
    return ComplianceMapper(catalog)


@pytest.fixture
def assessment():
    configuration = load_configuration(FIXTURE)

    return build_engine().run(
        configuration.domain,
        configuration.assessment_data(),
    )


def certificate_findings(assessment):
    return {
        finding.finding_id: finding
        for finding in assessment.findings
        if finding.finding_id.startswith("ADS-CS-")
    }


def test_certificate_catalog_inventory(catalog):
    identifiers = {
        identifier
        for identifier in catalog.mappings
        if identifier.startswith("ADS-CS-")
    }

    assert identifiers == set(CONTROL_IDS)


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_COVERAGE.items()),
)
def test_certificate_framework_coverage(
    catalog,
    framework,
    expected,
):
    mapped = {
        identifier
        for identifier in CONTROL_IDS
        if any(
            reference.framework.value == framework
            for reference in catalog.mappings[identifier]
        )
    }

    assert len(mapped) == expected


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_ENTRIES.items()),
)
def test_certificate_framework_entries(
    catalog,
    framework,
    expected,
):
    counts = Counter(
        reference.framework.value
        for identifier in CONTROL_IDS
        for reference in catalog.mappings[identifier]
    )

    assert counts[framework] == expected


def test_certificate_total_mapping_entries(catalog):
    assert sum(
        len(catalog.mappings[identifier])
        for identifier in CONTROL_IDS
    ) == 51


def test_certificate_pci_mapping_inventory(catalog):
    mapped = {
        identifier
        for identifier in CONTROL_IDS
        if any(
            reference.framework.value == "PCI DSS v4.0.1"
            for reference in catalog.mappings[identifier]
        )
    }

    assert mapped == EXPECTED_PCI_MAPPED


@pytest.mark.parametrize("identifier", CONTROL_IDS)
def test_certificate_mapping_metadata(catalog, identifier):
    references = catalog.mappings[identifier]

    assert references

    for reference in references:
        assert reference.control_id.strip()
        assert reference.description.strip()
        assert reference.source.strip()
        assert reference.relationship.value == "supporting"


@pytest.mark.parametrize("identifier", CONTROL_IDS)
def test_certificate_no_duplicate_references(
    catalog,
    identifier,
):
    references = catalog.mappings[identifier]

    keys = [
        (reference.framework, reference.control_id)
        for reference in references
    ]

    assert len(keys) == len(set(keys))


@pytest.mark.parametrize("identifier", CONTROL_IDS)
def test_certificate_enrichment_frameworks(
    mapper,
    assessment,
    identifier,
):
    enriched = mapper.enrich(assessment)

    finding = certificate_findings(enriched)[identifier]

    frameworks = {
        reference.framework
        for reference in finding.compliance
    }

    assert "NIST SP 800-53 Rev. 5" in frameworks
    assert "ISO/IEC 27001:2022" in frameworks

    if identifier in EXPECTED_PCI_MAPPED:
        assert "PCI DSS v4.0.1" in frameworks
    else:
        assert "PCI DSS v4.0.1" not in frameworks


def test_certificate_enrichment_preserves_findings(
    mapper,
    assessment,
):
    enriched = mapper.enrich(assessment)

    original = certificate_findings(assessment)
    updated = certificate_findings(enriched)

    assert original.keys() == updated.keys()

    for identifier in CONTROL_IDS:
        before = original[identifier].model_dump(
            exclude={"compliance"}
        )

        after = updated[identifier].model_dump(
            exclude={"compliance"}
        )

        assert before == after


def test_certificate_enrichment_preserves_completeness(
    mapper,
    assessment,
):
    enriched = mapper.enrich(assessment)

    assert enriched.security_score == assessment.security_score

    assert (
        enriched.assessment_completeness
        == assessment.assessment_completeness
    )

    assert enriched.is_complete == assessment.is_complete


def test_certificate_missing_evidence_remains_unassessed(mapper):
    assessment = build_engine().run(
        "lab.example.com",
        {},
    )

    enriched = mapper.enrich(assessment)

    findings = certificate_findings(enriched)

    assert len(findings) == 15

    for finding in findings.values():
        assert finding.status == Status.NOT_ASSESSED
        assert finding.compliance


def test_certificate_enrichment_does_not_mutate_source(
    mapper,
    assessment,
):
    before = assessment.model_dump()

    mapper.enrich(assessment)

    assert assessment.model_dump() == before


def test_certificate_enrichment_idempotency(
    mapper,
    assessment,
):
    first = mapper.enrich(assessment)
    second = mapper.enrich(first)

    assert first.model_dump() == second.model_dump()


def test_certificate_catalog_inventory_validation(
    mapper,
    assessment,
):
    mapper.validate_inventory(assessment)
