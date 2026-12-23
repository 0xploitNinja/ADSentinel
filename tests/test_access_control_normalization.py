from pathlib import Path

import pytest

from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.normalization_models import (
    ResolutionStatus,
)
from adsentinel.collectors.observation_extractor import (
    extract_observations,
)
from adsentinel.core.baseline import AccessControlBaseline
from adsentinel.core.configuration import DomainConfiguration
from adsentinel.core.models import Status
from adsentinel.modules.access_control import AccessControlAudit

DOMAIN = "lab.example.com"

FIELDS = tuple(AccessControlBaseline.model_fields)

CONTROLS = tuple(
    (f"ADS-ACL-{index:03d}", field)
    for index, field in enumerate(FIELDS, 1)
)

FIXTURES = Path(__file__).parent / "fixtures"


def make_collection(values=None, references=None):
    configuration = DomainConfiguration.model_validate({
        "domain": DOMAIN,
        "access_control": {
            **(values or {}),
            "evidence_references": references or {},
        },
    })

    evidence = EvidenceRecord(
        source=EvidenceSource.OFFLINE_JSON,
        collector_id="LAB-ACL-TEST",
        description="Synthetic ACL governance evidence.",
        status=CollectionStatus.PARTIAL,
    )

    return CollectionResult(
        collector_id="LAB-ACL-TEST",
        configuration=configuration,
        evidence=[evidence],
    )


def normalize(*collections):
    return normalize_collections(
        tuple(collections),
        domain=DOMAIN,
    )


def get_observation(result, field):
    return next(
        observation
        for observation in result.observations
        if observation.field_path == f"access_control.{field}"
    )


def get_finding(result, control_id):
    configuration = build_normalized_configuration(result)

    return next(
        finding
        for finding in AccessControlAudit().assess(
            configuration.assessment_data()
        )
        if finding.finding_id == control_id
    )


def test_acl_inventory():
    result = normalize(make_collection())

    acl_observations = [
        observation
        for observation in result.observations
        if observation.field_path.startswith("access_control.")
    ]

    assert len(acl_observations) == 12
    assert result.total_fields == 149


def test_empty_acl_evidence():
    result = normalize(make_collection())

    assert result.resolved_count == 0
    assert result.unavailable_count == 149
    assert result.conflict_count == 0


@pytest.mark.parametrize("field", FIELDS)
def test_observation_extraction(field):
    collection = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE"},
    )

    observations = extract_observations(collection)

    assert len(observations) == 1

    observation = observations[0]

    assert observation.field_path == f"access_control.{field}"
    assert observation.value is True
    assert observation.collection_id == collection.collection_id
    assert observation.collector_id == collection.collector_id

    assert observation.evidence_id == (
        collection.evidence[0].evidence_id
    )

    assert observation.evidence_reference == "LAB-ACL-EVIDENCE"


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_single_source_resolution(field, value):
    result = normalize(
        make_collection(
            {field: value},
            {field: "LAB-ACL-EVIDENCE"},
        )
    )

    observation = get_observation(result, field)

    assert observation.status == ResolutionStatus.SINGLE_SOURCE
    assert observation.resolved_value is value
    assert len(observation.observations) == 1

    assert result.resolved_count == 1
    assert result.conflict_count == 0


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_consistent_sources(field, value):
    first = make_collection(
        {field: value},
        {field: "LAB-ACL-EVIDENCE"},
    )

    second = make_collection(
        {field: value},
        {field: "LAB-ACL-EVIDENCE"},
    )

    result = normalize(first, second)

    observation = get_observation(result, field)

    assert observation.status == ResolutionStatus.CONSISTENT
    assert observation.resolved_value is value
    assert len(observation.observations) == 2
    assert result.conflict_count == 0


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_conflicting_sources(control_id, field):
    first = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE-A"},
    )

    second = make_collection(
        {field: False},
        {field: "LAB-ACL-EVIDENCE-B"},
    )

    result = normalize(first, second)

    observation = get_observation(result, field)

    assert observation.status == ResolutionStatus.CONFLICT
    assert observation.resolved_value is None
    assert result.conflict_count == 1

    configuration = build_normalized_configuration(result)

    policy = configuration.assessment_data().get(
        "access_control",
        {},
    )

    assert field not in policy

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_ASSESSED


@pytest.mark.parametrize("field", FIELDS)
def test_unavailable_observation(field):
    result = normalize(make_collection())

    observation = get_observation(result, field)

    assert observation.status == ResolutionStatus.UNAVAILABLE
    assert observation.resolved_value is None
    assert not observation.observations


@pytest.mark.parametrize("control_id,field", CONTROLS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, Status.PASS),
        (False, Status.FAIL),
    ],
)
def test_normalized_assessment(control_id, field, value, expected):
    result = normalize(
        make_collection(
            {field: value},
            {field: "LAB-ACL-EVIDENCE"},
        )
    )

    finding = get_finding(result, control_id)

    assert finding.status == expected
    assert finding.observed_value is value
    assert finding.evidence_reference == "LAB-ACL-EVIDENCE"


@pytest.mark.parametrize("field", FIELDS)
def test_reference_preservation(field):
    result = normalize(
        make_collection(
            {field: True},
            {field: "LAB-ACL-EVIDENCE"},
        )
    )

    configuration = build_normalized_configuration(result)

    assert configuration.access_control is not None

    assert configuration.access_control.evidence_references == {
        field: "LAB-ACL-EVIDENCE"
    }


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_missing_reference_prevents_pass(control_id, field):
    result = normalize(
        make_collection({field: True})
    )

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_different_references_prevent_pass(control_id, field):
    first = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE-A"},
    )

    second = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE-B"},
    )

    result = normalize(first, second)

    observation = get_observation(result, field)

    assert observation.status == ResolutionStatus.CONSISTENT
    assert observation.resolved_value is True

    finding = get_finding(result, control_id)

    assert finding.status == Status.NOT_ASSESSED
    assert finding.evidence_reference is None


@pytest.mark.parametrize("control_id,field", CONTROLS)
def test_identical_references_preserved(control_id, field):
    first = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE"},
    )

    second = make_collection(
        {field: True},
        {field: "LAB-ACL-EVIDENCE"},
    )

    result = normalize(first, second)

    finding = get_finding(result, control_id)

    assert finding.status == Status.PASS
    assert finding.evidence_reference == "LAB-ACL-EVIDENCE"


def test_complete_fixture_normalization():
    configuration = load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )

    collection = CollectionResult(
        collector_id="LAB-ACL-TEST",
        configuration=configuration,
        evidence=[
            EvidenceRecord(
                source=EvidenceSource.OFFLINE_JSON,
                collector_id="LAB-ACL-TEST",
                description="Complete synthetic governance fixture.",
                status=CollectionStatus.PARTIAL,
            )
        ],
    )

    result = normalize(collection)

    assert result.total_fields == 149
    assert result.resolved_count == 149
    assert result.conflict_count == 0
    assert result.unavailable_count == 0

    rebuilt = build_normalized_configuration(result)

    assert rebuilt.access_control == configuration.access_control

    findings = AccessControlAudit().assess(
        rebuilt.assessment_data()
    )

    assert len(findings) == 12

    assert all(
        finding.status == Status.PASS
        for finding in findings
    )


def test_conflict_isolation():
    first_field, second_field = FIELDS[:2]

    first = make_collection(
        {
            first_field: True,
            second_field: True,
        },
        {
            first_field: "LAB-ACL-A",
            second_field: "LAB-ACL-B",
        },
    )

    second = make_collection(
        {
            first_field: False,
            second_field: True,
        },
        {
            first_field: "LAB-ACL-A",
            second_field: "LAB-ACL-B",
        },
    )

    result = normalize(first, second)

    assert result.conflict_count == 1

    assert (
        get_finding(result, "ADS-ACL-001").status
        == Status.NOT_ASSESSED
    )

    assert (
        get_finding(result, "ADS-ACL-002").status
        == Status.PASS
    )
