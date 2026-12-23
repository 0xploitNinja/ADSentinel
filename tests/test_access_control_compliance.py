"""Verify provisional ACL compliance associations without altering assessments."""

from collections import Counter
from pathlib import Path

import pytest

from adsentinel.collectors.file_import import load_configuration
from adsentinel.compliance.loader import load_default_catalog
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.registry import build_engine

ACL_IDS = {f"ADS-ACL-{index:03d}" for index in range(1, 13)}
NIST = "NIST SP 800-53 Rev. 5"
ISO = "ISO/IEC 27001:2022"
PCI = "PCI DSS v4.0.1"
SOC2 = "SOC 2 Type II"
PCI_IDS = {"ADS-ACL-003", "ADS-ACL-005", "ADS-ACL-007", "ADS-ACL-008"}
SOC2_IDS = {"ADS-ACL-001", "ADS-ACL-002"}


@pytest.fixture
def catalog():
    return load_default_catalog()


def test_acl_catalog_inventory(catalog):
    assert {key for key in catalog.mappings if key.startswith("ADS-ACL-")} == ACL_IDS


@pytest.mark.parametrize("identifier", sorted(ACL_IDS))
def test_acl_reference_metadata(catalog, identifier):
    references = catalog.mappings[identifier]
    frameworks = {reference.framework.value for reference in references}
    expected = {NIST, ISO}
    if identifier in PCI_IDS:
        expected.add(PCI)
    if identifier in SOC2_IDS:
        expected.add(SOC2)
    assert frameworks == expected
    assert all(reference.relationship.value == "supporting" for reference in references)
    assert len({(ref.framework, ref.control_id) for ref in references}) == len(references)
    # All ACL associations are derived from reference identifiers in the previous catalog.
    existing = {
        (ref.framework, ref.control_id, ref.source)
        for key, refs in catalog.mappings.items() if key not in ACL_IDS
        for ref in refs
    }
    assert all((ref.framework, ref.control_id, ref.source) in existing for ref in references)


def test_acl_reference_counts(catalog):
    counts = Counter(
        ref.framework.value
        for identifier in ACL_IDS
        for ref in catalog.mappings[identifier]
    )
    assert counts == {NIST: 15, ISO: 14, PCI: 4, SOC2: 2}


@pytest.mark.parametrize(
    "fixture_name,complete",
    [
        ("expanded_assurance_configuration.json", True),
        ("advanced_group_policy_configuration.json", False),
    ],
)
def test_acl_enrichment_preserves_evidence_and_status(catalog, fixture_name, complete):
    config = load_configuration(Path(__file__).parent / "fixtures" / fixture_name)
    result = build_engine().run(config.domain, config.assessment_data())
    original = result.model_dump()
    mapper = ComplianceMapper(catalog)
    enriched = mapper.enrich(result)
    assert result.model_dump() == original
    assert enriched.is_complete is complete
    assert enriched.assessment_completeness == result.assessment_completeness
    assert enriched.security_score == result.security_score
    before = {finding.finding_id: finding for finding in result.findings}
    for finding in enriched.findings:
        if finding.finding_id in ACL_IDS:
            assert finding.compliance
            assert finding.status == before[finding.finding_id].status
            assert finding.evidence_reference == before[finding.finding_id].evidence_reference
    assert enriched.compliance_summary["mapped_controls"] == 150
