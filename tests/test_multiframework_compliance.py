from collections import Counter

import pytest

from adsentinel.compliance.loader import load_default_catalog
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.assurance_catalog import ASSURANCE_IDS
from adsentinel.core.registry import build_engine


@pytest.fixture
def catalog():
    return load_default_catalog()


@pytest.fixture
def inventory():
    return build_engine().run(
        "lab.example.com",
        {},
    )


@pytest.fixture
def mapper(catalog):
    return ComplianceMapper(catalog)


EXPECTED_COVERAGE = {
    "NIST SP 800-53 Rev. 5": 150,
    "ISO/IEC 27001:2022": 87,
    "PCI DSS v4.0.1": 52,
    "SOC 2 Type II": 53,
}

EXPECTED_ENTRIES = {
    "NIST SP 800-53 Rev. 5": 176,
    "ISO/IEC 27001:2022": 105,
    "PCI DSS v4.0.1": 55,
    "SOC 2 Type II": 53,
}

EXPECTED_PCI_UNMAPPED = {
    "ADS-ACL-001",
    "ADS-ACL-002",
    "ADS-ACL-004",
    "ADS-ACL-006",
    "ADS-ACL-009",
    "ADS-ACL-010",
    "ADS-ACL-011",
    "ADS-ACL-012",
    "ADS-AGE-001",
    "ADS-AGE-003",
    "ADS-ACC-005",
    "ADS-ACC-006",
    "ADS-SVC-001",
    "ADS-SVC-002",
    "ADS-DC-005",
    "ADS-GPO-004",
    "ADS-GPO-006",
    "ADS-GPO-007",
    "ADS-GPO-008",
    "ADS-GPO-009",
    "ADS-GPO-010",
    "ADS-GPO-011",
    "ADS-GPO-012",
    "ADS-GPO-013",
    "ADS-GPO-014",
    "ADS-GPO-015",
    "ADS-CS-001",
    "ADS-CS-004",
    "ADS-CS-007",
    "ADS-CS-008",
    "ADS-CS-009",
    "ADS-CS-011",
    "ADS-CS-012",
    "ADS-CS-014",
    "ADS-CS-015",
}


def test_supported_frameworks(catalog):
    frameworks = {
        reference.framework.value
        for references in catalog.mappings.values()
        for reference in references
    }

    assert frameworks == set(EXPECTED_COVERAGE)


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_COVERAGE.items()),
)
def test_framework_mapping_coverage(
    mapper,
    inventory,
    framework,
    expected,
):
    summary = mapper.summarize(inventory)

    assert summary["frameworks"][framework] == expected


@pytest.mark.parametrize(
    "framework,expected",
    list(EXPECTED_ENTRIES.items()),
)
def test_framework_mapping_entries(
    catalog,
    framework,
    expected,
):
    counts = Counter(
        reference.framework.value
        for references in catalog.mappings.values()
        for reference in references
    )

    assert counts[framework] == expected


def test_total_mapping_entries(catalog):
    assert sum(
        len(references)
        for references in catalog.mappings.values()
    ) == 389


def test_pci_unmapped_controls(catalog):
    unmapped = {
        identifier
        for identifier, references in catalog.mappings.items()
        if not any(
            reference.framework.value == "PCI DSS v4.0.1"
            for reference in references
        )
    }

    assert unmapped == EXPECTED_PCI_UNMAPPED | ASSURANCE_IDS


def test_all_mappings_are_supporting(catalog):
    for references in catalog.mappings.values():
        for reference in references:
            assert reference.relationship.value == "supporting"


def test_catalog_inventory(mapper, inventory):
    mapper.validate_inventory(inventory)


def test_combined_mapping_coverage(mapper, inventory):
    summary = mapper.summarize(inventory)

    assert summary["total_controls"] == 150
    assert summary["mapped_controls"] == 150
    assert summary["unmapped_controls"] == 0
    assert summary["mapping_coverage"] == 100.0


def test_enrichment_preserves_statuses(mapper, inventory):
    enriched = mapper.enrich(inventory)

    assert [
        (finding.finding_id, finding.status)
        for finding in enriched.findings
    ] == [
        (finding.finding_id, finding.status)
        for finding in inventory.findings
    ]


def test_multiframework_enrichment(mapper, inventory):
    enriched = mapper.enrich(inventory)

    for finding in enriched.findings:
        frameworks = {
            reference.framework
            for reference in finding.compliance
        }

        if finding.finding_id in ASSURANCE_IDS:
            assert "NIST SP 800-53 Rev. 5" in frameworks
            continue

        assert "NIST SP 800-53 Rev. 5" in frameworks
        assert "ISO/IEC 27001:2022" in frameworks

        if finding.finding_id in EXPECTED_PCI_UNMAPPED:
            assert "PCI DSS v4.0.1" not in frameworks
        else:
            assert "PCI DSS v4.0.1" in frameworks


def test_multiframework_enrichment_idempotency(
    mapper,
    inventory,
):
    first = mapper.enrich(inventory)
    second = mapper.enrich(first)

    assert first.model_dump() == second.model_dump()
