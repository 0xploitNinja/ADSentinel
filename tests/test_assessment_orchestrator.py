import pytest

from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
    assess_scoped_collections,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.control_applicability import (
    ControlApplicability,
    ControlScope,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.scoped_collection import (
    ScopedCollection,
)
from adsentinel.core.configuration import DomainConfiguration
from adsentinel.core.models import Status

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"


def make_collection(
    settings=None,
    scope_type=ScopeType.DOMAIN,
    controller_id=None,
    domain=DOMAIN,
):
    configuration = DomainConfiguration.model_validate(
        {
            "schema_version": "1.0",
            "domain": domain,
            **(settings or {}),
        }
    )

    collection = CollectionResult(
        collector_id="ADS-COL-TEST",
        configuration=configuration,
        evidence=[
            EvidenceRecord(
                source=EvidenceSource.OFFLINE_JSON,
                collector_id="ADS-COL-TEST",
                description="Synthetic configuration evidence.",
                status=CollectionStatus.PARTIAL,
            )
        ],
    )

    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=scope_type,
            domain=domain,
            controller_id=controller_id,
        ),
        collection=collection,
    )


@pytest.fixture
def domain_collection():
    return make_collection(
        {
            "password_policy": {
                "minimum_password_length": 14,
                "password_history_count": 24,
                "complexity_enabled": True,
                "reversible_encryption_enabled": False,
            }
        }
    )


@pytest.fixture
def controller_collection():
    return make_collection(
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


def run_assessment(*collections, **kwargs):
    return assess_scoped_collections(
        collections,
        domain=DOMAIN,
        **kwargs,
    )


def get_finding(scoped, control_id):
    return next(
        finding
        for finding in scoped.assessment.findings
        if finding.finding_id == control_id
    )


def test_result_type(domain_collection):
    result = run_assessment(domain_collection)

    assert isinstance(result, ScopedAssessmentResult)


def test_result_domain(domain_collection):
    result = run_assessment(domain_collection)

    assert result.domain == DOMAIN


def test_domain_only_assessment(domain_collection):
    result = run_assessment(domain_collection)

    assert result.aggregation.scope_count == 1
    assert result.aggregation.controller_count == 0
    assert result.aggregation.domain_assessment is not None


def test_controller_only_assessment(controller_collection):
    result = run_assessment(controller_collection)

    assert result.aggregation.scope_count == 1
    assert result.aggregation.controller_count == 1
    assert result.aggregation.domain_assessment is None


def test_combined_scope_assessment(
    domain_collection,
    controller_collection,
):
    result = run_assessment(
        domain_collection,
        controller_collection,
    )

    assert result.aggregation.scope_count == 2
    assert result.aggregation.controller_count == 1
    assert result.aggregation.total_checks == 300


def test_multiple_controller_assessments(
    controller_collection,
):
    second = make_collection(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        controller_id=DC02,
    )

    result = run_assessment(
        controller_collection,
        second,
    )

    assert result.aggregation.controller_count == 2
    assert result.aggregation.total_checks == 300


def test_password_policy_result(domain_collection):
    result = run_assessment(domain_collection)

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.PASS
    assert finding.observed_value == 14


def test_noncompliant_configuration():
    collection = make_collection(
        {
            "password_policy": {
                "minimum_password_length": 8,
            }
        }
    )

    result = run_assessment(collection)

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.FAIL


def test_missing_configuration_not_assessed():
    result = run_assessment(make_collection())

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.NOT_ASSESSED


def test_domain_control_excluded_from_controller(
    controller_collection,
):
    result = run_assessment(controller_collection)

    scoped = result.aggregation.controller_assessments[0]

    assert get_finding(
        scoped,
        "ADS-PWD-001",
    ).status == Status.NOT_APPLICABLE


def test_controller_control_excluded_from_domain(
    domain_collection,
):
    result = run_assessment(domain_collection)

    assert get_finding(
        result.aggregation.domain_assessment,
        "ADS-AUTH-001",
    ).status == Status.NOT_APPLICABLE


def test_controller_configuration_result(
    controller_collection,
):
    result = run_assessment(controller_collection)

    scoped = result.aggregation.controller_assessments[0]

    assert get_finding(
        scoped,
        "ADS-AUTH-001",
    ).status == Status.PASS


def test_default_pending_controls(domain_collection):
    result = run_assessment(domain_collection)

    assert result.unclassified_controls == ()


def test_pending_controls_not_assessed(domain_collection):
    policy = ControlApplicability(
        policy_version="synthetic-test-policy",
        assignments={
            "ADS-PWD-001": ControlScope.DOMAIN,
        },
    )

    result = run_assessment(
        domain_collection,
        policy=policy,
    )

    assert len(result.unclassified_controls) == 149

    for control_id in result.unclassified_controls:
        assert get_finding(
            result.aggregation.domain_assessment,
            control_id,
        ).status == Status.NOT_ASSESSED

    assert not result.is_complete


@pytest.mark.parametrize(
    "control_id",
    ("ADS-AUTH-003", "ADS-AUTH-004"),
)
def test_authentication_controls_excluded_from_domain(
    domain_collection,
    control_id,
):
    result = run_assessment(domain_collection)

    finding = get_finding(
        result.aggregation.domain_assessment,
        control_id,
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert finding.observed_value is None


@pytest.mark.parametrize(
    "control_id",
    ("ADS-AUTH-003", "ADS-AUTH-004"),
)
def test_missing_controller_authentication_evidence(
    controller_collection,
    control_id,
):
    result = run_assessment(controller_collection)

    finding = get_finding(
        result.aggregation.controller_assessments[0],
        control_id,
    )

    assert finding.status == Status.NOT_ASSESSED
    assert finding.observed_value is None
    assert not result.is_complete


@pytest.mark.parametrize(
    "control_id,field",
    (
        ("ADS-AUTH-003", "ntlm_restriction_policy_enabled"),
        ("ADS-AUTH-004", "kerberos_modern_encryption_required"),
    ),
)
@pytest.mark.parametrize(
    "observed,expected_status",
    (
        (True, Status.PASS),
        (False, Status.FAIL),
    ),
)
def test_controller_authentication_policy(
    control_id,
    field,
    observed,
    expected_status,
):
    collection = make_collection(
        {
            "authentication": {
                field: observed,
            }
        },
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )

    result = run_assessment(collection)

    finding = get_finding(
        result.aggregation.controller_assessments[0],
        control_id,
    )

    assert finding.status == expected_status
    assert finding.observed_value is observed



def test_default_applicability_version(domain_collection):
    result = run_assessment(domain_collection)

    assert "draft" in result.applicability_version


def test_partial_assessment_is_incomplete(
    domain_collection,
):
    result = run_assessment(domain_collection)

    assert not result.is_complete


def test_conflicting_evidence_not_assessed(
    domain_collection,
):
    conflicting = make_collection(
        {
            "password_policy": {
                "minimum_password_length": 8,
            }
        }
    )

    result = run_assessment(
        domain_collection,
        conflicting,
    )

    finding = get_finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    )

    assert finding.status == Status.NOT_ASSESSED
    assert result.normalization.total_conflicts == 1
    assert not result.is_complete


def test_matching_evidence_is_resolved(
    domain_collection,
):
    matching = make_collection(
        {
            "password_policy": {
                "minimum_password_length": 14,
            }
        }
    )

    result = run_assessment(
        domain_collection,
        matching,
    )

    assert result.normalization.total_conflicts == 0

    assert get_finding(
        result.aggregation.domain_assessment,
        "ADS-PWD-001",
    ).status == Status.PASS


def test_unknown_scope_isolated(domain_collection):
    unknown = make_collection(
        scope_type=ScopeType.UNKNOWN,
    )

    result = run_assessment(
        domain_collection,
        unknown,
    )

    assert result.normalization.unknown_count == 1
    assert result.aggregation.unknown_collection_count == 1
    assert result.aggregation.scope_count == 1
    assert not result.is_complete


def test_unknown_only_assessment():
    unknown = make_collection(
        scope_type=ScopeType.UNKNOWN,
    )

    result = run_assessment(unknown)

    assert result.aggregation.scope_count == 0
    assert result.aggregation.total_checks == 0
    assert result.aggregation.unknown_collection_count == 1
    assert not result.is_complete


def test_empty_collection_input_rejected():
    with pytest.raises(CollectionError):
        run_assessment()


def test_duplicate_collection_rejected(domain_collection):
    with pytest.raises(CollectionError):
        run_assessment(
            domain_collection,
            domain_collection,
        )


def test_cross_domain_collection_rejected():
    collection = make_collection(
        domain="other.example.com",
    )

    with pytest.raises(CollectionError):
        run_assessment(collection)


def test_custom_policy_version(domain_collection):
    policy = ControlApplicability(
        policy_version="synthetic-test-policy",
        assignments={
            "ADS-PWD-001": ControlScope.DOMAIN,
        },
    )

    result = run_assessment(
        domain_collection,
        policy=policy,
    )

    assert result.applicability_version == (
        "synthetic-test-policy"
    )

    assert len(result.unclassified_controls) == 149


def test_invalid_policy_inventory_rejected(
    domain_collection,
):
    policy = ControlApplicability(
        policy_version="synthetic-test-policy",
        assignments={
            "ADS-TEST-999": ControlScope.DOMAIN,
        },
    )

    with pytest.raises(CollectionError):
        run_assessment(
            domain_collection,
            policy=policy,
        )


def test_original_collection_preserved(domain_collection):
    original = domain_collection.model_dump_json()

    run_assessment(domain_collection)

    assert domain_collection.model_dump_json() == original


def test_original_policy_preserved(domain_collection):
    policy = ControlApplicability(
        policy_version="synthetic-test-policy",
        assignments={
            "ADS-PWD-001": ControlScope.DOMAIN,
        },
    )

    original = policy.model_dump_json()

    run_assessment(
        domain_collection,
        policy=policy,
    )

    assert policy.model_dump_json() == original


def test_aggregate_status_accounting(
    domain_collection,
    controller_collection,
):
    result = run_assessment(
        domain_collection,
        controller_collection,
    )

    aggregation = result.aggregation

    assert sum(
        aggregation.status_counts.values()
    ) == aggregation.total_checks

    assert aggregation.assessed_checks == (
        aggregation.passed_checks
        + aggregation.failed_checks
    )


def test_controller_results_remain_independent(
    controller_collection,
):
    second = make_collection(
        {
            "authentication": {
                "ldap_signing_enforced": False,
            }
        },
        ScopeType.DOMAIN_CONTROLLER,
        DC02,
    )

    result = run_assessment(
        controller_collection,
        second,
    )

    controllers = {
        scoped.controller_id: scoped
        for scoped in result.aggregation.controller_assessments
    }

    assert get_finding(
        controllers[DC01],
        "ADS-AUTH-001",
    ).status == Status.PASS

    assert get_finding(
        controllers[DC02],
        "ADS-AUTH-001",
    ).status == Status.FAIL


def test_normalization_provenance_preserved(
    domain_collection,
):
    result = run_assessment(domain_collection)

    normalized = result.normalization.domain_result

    assert normalized is not None

    assert normalized.collection_ids == (
        domain_collection.collection_id,
    )


def test_pass_rate_and_completeness_are_independent(
    domain_collection,
):
    result = run_assessment(domain_collection)

    assert result.aggregation.control_pass_rate == 100.0

    assert result.aggregation.assessment_completeness < 100.0

    assert not result.is_complete


def test_inventory_engine_error_rejected(
    monkeypatch,
    domain_collection,
):
    from adsentinel.collectors import assessment_orchestrator
    from adsentinel.core.registry import build_engine

    engine = build_engine()
    inventory = engine.run(DOMAIN, {})

    inventory.findings[0].status = Status.ERROR

    monkeypatch.setattr(
        engine,
        "run",
        lambda *args, **kwargs: inventory,
    )

    monkeypatch.setattr(
        assessment_orchestrator,
        "build_engine",
        lambda baseline: engine,
    )

    with pytest.raises(
        CollectionError,
        match="control inventory could not be established",
    ):
        run_assessment(domain_collection)


@pytest.mark.parametrize(
    "invalid_inventory",
    ("empty", "duplicate"),
)
def test_invalid_engine_inventory_rejected(
    monkeypatch,
    domain_collection,
    invalid_inventory,
):
    from adsentinel.collectors import assessment_orchestrator
    from adsentinel.core.registry import build_engine

    engine = build_engine()
    inventory = engine.run(DOMAIN, {})

    if invalid_inventory == "empty":
        inventory.findings.clear()
    else:
        inventory.findings.append(
            inventory.findings[0].model_copy(deep=True)
        )

    monkeypatch.setattr(
        engine,
        "run",
        lambda *args, **kwargs: inventory,
    )

    monkeypatch.setattr(
        assessment_orchestrator,
        "build_engine",
        lambda baseline: engine,
    )

    with pytest.raises(
        CollectionError,
        match="control inventory is invalid",
    ):
        run_assessment(domain_collection)


def test_scoped_engine_error_rejected(
    monkeypatch,
    domain_collection,
):
    from unittest.mock import Mock

    from adsentinel.collectors import assessment_orchestrator
    from adsentinel.core.registry import build_engine

    engine = build_engine()
    inventory = engine.run(DOMAIN, {})
    assessment = inventory.model_copy(deep=True)

    assessment.findings[0].status = Status.ERROR

    monkeypatch.setattr(
        engine,
        "run",
        Mock(side_effect=[inventory, assessment]),
    )

    monkeypatch.setattr(
        assessment_orchestrator,
        "build_engine",
        lambda baseline: engine,
    )

    with pytest.raises(
        CollectionError,
        match="Scoped assessment contains errors",
    ):
        run_assessment(domain_collection)


@pytest.mark.parametrize(
    "inventory_change",
    ("removed", "replaced"),
)
def test_scoped_inventory_drift_rejected(
    monkeypatch,
    domain_collection,
    inventory_change,
):
    from unittest.mock import Mock

    from adsentinel.collectors import assessment_orchestrator
    from adsentinel.core.registry import build_engine

    engine = build_engine()
    inventory = engine.run(DOMAIN, {})
    assessment = inventory.model_copy(deep=True)

    if inventory_change == "removed":
        assessment.findings.pop()
    else:
        assessment.findings[0].finding_id = "ADS-TEST-999"

    monkeypatch.setattr(
        engine,
        "run",
        Mock(side_effect=[inventory, assessment]),
    )

    monkeypatch.setattr(
        assessment_orchestrator,
        "build_engine",
        lambda baseline: engine,
    )

    with pytest.raises(
        CollectionError,
        match="control inventory has changed",
    ):
        run_assessment(domain_collection)


def test_applicability_filter_error_is_sanitized(
    monkeypatch,
    domain_collection,
):
    from unittest.mock import Mock

    from adsentinel.collectors import assessment_orchestrator

    internal_message = "Synthetic internal diagnostic."

    monkeypatch.setattr(
        assessment_orchestrator,
        "apply_scope_applicability",
        Mock(side_effect=ValueError(internal_message)),
    )

    with pytest.raises(
        CollectionError,
        match="applicability filtering failed",
    ) as error:
        run_assessment(domain_collection)

    assert internal_message not in str(error.value)
    assert error.value.__suppress_context__ is True
