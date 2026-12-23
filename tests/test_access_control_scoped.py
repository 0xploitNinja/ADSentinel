from pathlib import Path

import pytest

from adsentinel.collectors.assessment_orchestrator import (
    assess_scoped_collections,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.scoped_collection import (
    ScopedCollection,
)
from adsentinel.core.baseline import (
    AccessControlBaseline,
    SecurityBaseline,
)
from adsentinel.core.models import Status

DOMAIN = "lab.example.com"

FIXTURES = Path(__file__).parent / "fixtures"

FIELDS = tuple(AccessControlBaseline.model_fields)

CONTROLS = tuple(
    (f"ADS-ACL-{index:03d}", field)
    for index, field in enumerate(FIELDS, 1)
)


@pytest.fixture
def configuration():
    return load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )


def make_scoped_collection(
    configuration,
    controller=None,
):
    evidence = EvidenceRecord(
        source=EvidenceSource.OFFLINE_JSON,
        collector_id="LAB-ACL-SCOPED",
        description="Synthetic scoped governance evidence.",
        status=CollectionStatus.PARTIAL,
    )

    collection = CollectionResult(
        collector_id="LAB-ACL-SCOPED",
        configuration=configuration.model_copy(deep=True),
        evidence=[evidence],
    )

    scope = EvidenceScope(
        scope_type=(
            ScopeType.DOMAIN_CONTROLLER
            if controller
            else ScopeType.DOMAIN
        ),
        domain=DOMAIN,
        controller_id=controller,
    )

    return ScopedCollection(
        scope=scope,
        collection=collection,
    )


def assess(*collections, baseline=None):
    return assess_scoped_collections(
        tuple(collections),
        domain=DOMAIN,
        baseline=baseline,
    )


def all_findings(result):
    return [
        finding
        for scoped in result.aggregation.assessments
        for finding in scoped.assessment.findings
    ]


def scope_findings(result, scope_type):
    return [
        finding
        for scoped in result.aggregation.assessments
        if scoped.scope.scope_type == scope_type
        for finding in scoped.assessment.findings
    ]


def get_acl_finding(result, control_id, scope_type):
    return next(
        finding
        for finding in scope_findings(result, scope_type)
        if finding.finding_id == control_id
    )


def test_domain_only_assessment(configuration):
    result = assess(
        make_scoped_collection(configuration)
    )

    findings = all_findings(result)

    assert len(findings) == 150

    assert sum(
        finding.status == Status.PASS
        for finding in findings
    ) == 136

    assert sum(
        finding.status == Status.NOT_APPLICABLE
        for finding in findings
    ) == 14

    assert result.is_complete


def test_controller_only_assessment(configuration):
    result = assess(
        make_scoped_collection(
            configuration,
            "dc01.lab.example.com",
        )
    )

    findings = all_findings(result)

    assert len(findings) == 150

    assert sum(
        finding.status == Status.PASS
        for finding in findings
    ) == 13

    assert sum(
        finding.status == Status.NOT_APPLICABLE
        for finding in findings
    ) == 137


@pytest.mark.parametrize(
    "controller_count,expected_total,expected_passed,expected_na",
    [
        (1, 300, 149, 151),
        (2, 450, 162, 288),
        (3, 600, 175, 425),
    ],
)
def test_multi_controller_aggregation(
    configuration,
    controller_count,
    expected_total,
    expected_passed,
    expected_na,
):
    collections = [
        make_scoped_collection(configuration)
    ]

    collections.extend(
        make_scoped_collection(
            configuration,
            f"dc{index:02d}.lab.example.com",
        )
        for index in range(1, controller_count + 1)
    )

    result = assess(*collections)

    findings = all_findings(result)

    assert len(findings) == expected_total

    assert sum(
        finding.status == Status.PASS
        for finding in findings
    ) == expected_passed

    assert sum(
        finding.status == Status.NOT_APPLICABLE
        for finding in findings
    ) == expected_na

    assert result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_acl_domain_applicability(
    configuration,
    control_id,
    field,
):
    result = assess(
        make_scoped_collection(configuration)
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.PASS

    assert finding.evidence_reference == (
        configuration.access_control.evidence_references[field]
    )


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_acl_controller_exclusion(
    configuration,
    control_id,
    field,
):
    result = assess(
        make_scoped_collection(
            configuration,
            "dc01.lab.example.com",
        )
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN_CONTROLLER,
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None
    assert finding.evidence_reference is None
    assert not finding.impact
    assert not finding.remediation


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_acl_failure_is_domain_scoped(
    configuration,
    control_id,
    field,
):
    setattr(configuration.access_control, field, False)

    result = assess(
        make_scoped_collection(configuration),
        make_scoped_collection(
            configuration,
            "dc01.lab.example.com",
        ),
    )

    domain_finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    controller_finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN_CONTROLLER,
    )

    assert domain_finding.status == Status.FAIL
    assert controller_finding.status == Status.NOT_APPLICABLE

    assert sum(
        finding.status == Status.FAIL
        for finding in all_findings(result)
    ) == 1

    assert result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_missing_acl_attestation(
    configuration,
    control_id,
    field,
):
    setattr(configuration.access_control, field, None)

    result = assess(
        make_scoped_collection(configuration)
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert not result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_missing_acl_evidence_reference(
    configuration,
    control_id,
    field,
):
    configuration.access_control.evidence_references.pop(field)

    result = assess(
        make_scoped_collection(configuration)
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None
    assert not result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_conflicting_acl_evidence(
    configuration,
    control_id,
    field,
):
    conflicting = configuration.model_copy(deep=True)

    setattr(conflicting.access_control, field, False)

    result = assess(
        make_scoped_collection(configuration),
        make_scoped_collection(conflicting),
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert not result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_custom_acl_baseline(
    configuration,
    control_id,
    field,
):
    baseline = SecurityBaseline(
        access_control=AccessControlBaseline(
            **{field: False}
        )
    )

    result = assess(
        make_scoped_collection(configuration),
        baseline=baseline,
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert result.is_complete


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_acl_reference_preservation(
    configuration,
    control_id,
    field,
):
    result = assess(
        make_scoped_collection(configuration),
        make_scoped_collection(configuration),
    )

    finding = get_acl_finding(
        result,
        control_id,
        ScopeType.DOMAIN,
    )

    assert finding.status == Status.PASS

    assert finding.evidence_reference == (
        configuration.access_control.evidence_references[field]
    )


def test_no_duplicate_acl_assessments(configuration):
    result = assess(
        make_scoped_collection(configuration),
        make_scoped_collection(
            configuration,
            "dc01.lab.example.com",
        ),
        make_scoped_collection(
            configuration,
            "dc02.lab.example.com",
        ),
    )

    findings = [
        finding
        for finding in all_findings(result)
        if finding.finding_id.startswith("ADS-ACL-")
    ]

    assert len(findings) == 36

    assert sum(
        finding.status == Status.PASS
        for finding in findings
    ) == 12

    assert sum(
        finding.status == Status.NOT_APPLICABLE
        for finding in findings
    ) == 24


def test_legacy_fixture_remains_incomplete():
    configuration = load_configuration(
        FIXTURES / "advanced_group_policy_configuration.json"
    )

    result = assess(
        make_scoped_collection(configuration)
    )

    findings = [
        finding
        for finding in all_findings(result)
        if finding.finding_id.startswith("ADS-ACL-")
    ]

    assert len(findings) == 12

    assert all(
        finding.status == Status.NOT_ASSESSED
        for finding in findings
    )

    assert not result.is_complete
