"""Defensive assurance catalog: every additional control is independently assessed."""
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from adsentinel.collectors.applicability_catalog import (
    CONTROLLER_CONTROLS,
    DOMAIN_CONTROLS,
    build_default_applicability,
)
from adsentinel.collectors.configuration_builder import build_normalized_configuration
from adsentinel.collectors.conflict_resolver import normalize_collections
from adsentinel.collectors.control_applicability import ApplicabilityStatus
from adsentinel.collectors.evidence_scope import ScopeType
from adsentinel.collectors.field_inventory import get_configuration_inventory
from adsentinel.collectors.file_import import load_configuration
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.compliance.loader import load_default_catalog
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.assurance_catalog import ASSURANCE_GROUPS, ASSURANCE_IDS
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.configuration import DomainConfiguration
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.modules.assurance import AssuranceAudit

FIXTURES = Path(__file__).parent / "fixtures"
DOMAIN = "lab.example.com"
CASES = [(group, control) for group in ASSURANCE_GROUPS for control in group.controls]


@pytest.mark.parametrize("group,control", CASES, ids=[c.identifier for _, c in CASES])
@pytest.mark.parametrize("value,reference,required,expected", [
    (True, "SYNTHETIC-EVIDENCE", True, Status.PASS),
    (False, "SYNTHETIC-EVIDENCE", True, Status.FAIL),
    (True, None, True, Status.NOT_ASSESSED),
    (False, " ", True, Status.NOT_ASSESSED),
    (None, "SYNTHETIC-EVIDENCE", True, Status.NOT_ASSESSED),
    (True, "SYNTHETIC-EVIDENCE", False, Status.NOT_APPLICABLE),
    ("true", "SYNTHETIC-EVIDENCE", True, Status.ERROR),
    (True, 1, True, Status.ERROR),
])
def test_attestation(group, control, value, reference, required, expected):
    baseline = SecurityBaseline.model_validate({group.section: {control.field: required}})
    audit = AssuranceAudit(group, getattr(baseline, group.section))
    config = {group.section: {control.field: value, "evidence_references": {
        control.field: reference,
    }}}
    findings = audit.assess(config)
    assert len(findings) == 9
    finding = next(item for item in findings if item.finding_id == control.identifier)
    assert finding.status == expected
    assert finding.assessment_method == "manual_attestation"
    assert finding.remediation == (control.remediation if expected == Status.FAIL else "")
    assert finding.evidence_reference == (
        reference if required and isinstance(reference, str) and reference.strip() else None
    )
    assert sum(item.status == Status.PASS for item in findings) == int(expected == Status.PASS)


@pytest.mark.parametrize("group,control", CASES, ids=[c.identifier for _, c in CASES])
def test_strict_schema_and_scope(group, control):
    with pytest.raises(ValidationError):
        DomainConfiguration.model_validate({"domain": DOMAIN, group.section: {control.field: "true"}})
    with pytest.raises(ValidationError):
        SecurityBaseline.model_validate({group.section: {control.field: 1}})
    assert f"{group.section}.{control.field}" in get_configuration_inventory()
    assert control.identifier in DOMAIN_CONTROLS
    assert control.identifier not in CONTROLLER_CONTROLS
    engine = build_engine()
    inventory = tuple(f.finding_id for f in engine.run(DOMAIN, {}).findings)
    policy = build_default_applicability(inventory)
    assert policy.evaluate(control.identifier, ScopeType.DOMAIN) == ApplicabilityStatus.APPLICABLE
    assert policy.evaluate(control.identifier, ScopeType.DOMAIN_CONTROLLER) == (
        ApplicabilityStatus.NOT_APPLICABLE
    )


def test_inventory_and_legacy_evidence():
    engine = build_engine()
    legacy = load_configuration(FIXTURES / "access_control_configuration.json")
    result = engine.run(DOMAIN, legacy.assessment_data())
    assert len(engine.modules) == 19
    assert len(ASSURANCE_IDS) == 63
    ids = {f.finding_id for f in result.findings}
    assert len(ids) == len(result.findings) == 150
    assert result.passed_checks == 86
    assert result.assessment_completeness == 57.72
    assert not result.is_complete
    assert all(
        f.status == Status.NOT_ASSESSED and f.evidence_reference is None
        for f in result.findings if f.finding_id in ASSURANCE_IDS
    )


def test_complete_and_normalized_assessment():
    fixture = FIXTURES / "expanded_assurance_configuration.json"
    supplied = load_configuration(fixture)
    collection = LinuxCollector().collect(fixture, domain=DOMAIN)
    normalized = normalize_collections((collection,), domain=DOMAIN)
    assert normalized.total_fields == normalized.resolved_count == 149
    rebuilt = build_normalized_configuration(normalized)
    assert rebuilt == supplied
    result = build_engine().run(DOMAIN, rebuilt.assessment_data())
    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.is_complete
    assert all(f.evidence_reference for f in result.findings if f.finding_id in ASSURANCE_IDS)


def test_original_evidence_and_mapping_preserved():
    old = json.loads((FIXTURES / "access_control_configuration.json").read_text())
    new = json.loads((FIXTURES / "expanded_assurance_configuration.json").read_text())
    assert all(new[key] == value for key, value in old.items())
    assert set(new) - set(old) == {group.section for group in ASSURANCE_GROUPS}
    mapper = ComplianceMapper(load_default_catalog())
    result = build_engine().run(DOMAIN, {})
    mapper.validate_inventory(result)
    summary = mapper.summarize(result)
    assert summary["total_controls"] == 150
    assert summary["mapped_controls"] == 150
    assert summary["unmapped_controls"] == 0
    assert summary["mapping_coverage"] == 100.0
    assert ASSURANCE_IDS <= set(mapper.catalog.mappings)
    assert all(
        len(mapper.catalog.mappings[identifier]) >= 1
        and all(ref.relationship.value == "supporting" for ref in mapper.catalog.mappings[identifier])
        for identifier in ASSURANCE_IDS
    )
