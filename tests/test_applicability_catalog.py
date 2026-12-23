import pytest

from adsentinel.collectors import applicability_catalog
from adsentinel.collectors.applicability_catalog import (
    CATALOG_VERSION,
    CONTROLLER_CONTROLS,
    DOMAIN_CONTROLS,
    PENDING_CONTROLS,
    build_default_applicability,
)
from adsentinel.collectors.control_applicability import (
    ApplicabilityStatus,
    ControlScope,
)
from adsentinel.collectors.evidence_scope import ScopeType
from adsentinel.core.registry import build_engine

DOMAIN = "lab.example.com"


@pytest.fixture
def inventory():
    result = build_engine().run(DOMAIN, {})

    return tuple(
        finding.finding_id
        for finding in result.findings
    )


@pytest.fixture
def policy(inventory):
    return build_default_applicability(inventory)


def test_inventory_contains_eighty_seven_controls(inventory):
    assert len(inventory) == 150
    assert len(set(inventory)) == 150


def test_catalog_version(policy):
    assert policy.policy_version == CATALOG_VERSION


def test_catalog_is_draft():
    assert "draft" in CATALOG_VERSION


def test_domain_control_count():
    assert len(DOMAIN_CONTROLS) == 137


def test_controller_control_count():
    assert len(CONTROLLER_CONTROLS) == 13


def test_pending_control_count():
    assert len(PENDING_CONTROLS) == 0


def test_domain_controller_sets_are_disjoint():
    assert DOMAIN_CONTROLS.isdisjoint(
        CONTROLLER_CONTROLS
    )


def test_domain_pending_sets_are_disjoint():
    assert DOMAIN_CONTROLS.isdisjoint(
        PENDING_CONTROLS
    )


def test_controller_pending_sets_are_disjoint():
    assert CONTROLLER_CONTROLS.isdisjoint(
        PENDING_CONTROLS
    )


def test_catalog_matches_inventory(inventory):
    assert (
        DOMAIN_CONTROLS
        | CONTROLLER_CONTROLS
        | PENDING_CONTROLS
    ) == set(inventory)


def test_classified_control_count(policy):
    assert len(policy.assignments) == 150


def test_classification_coverage(policy, inventory):
    coverage = (
        len(policy.assignments)
        / len(inventory)
        * 100
    )

    assert coverage == 100.0


def test_pending_controls_remain_unclassified(
    policy,
    inventory,
):
    assert set(
        policy.unclassified_controls(inventory)
    ) == PENDING_CONTROLS


def test_expected_pending_controls():
    assert PENDING_CONTROLS == frozenset()


@pytest.mark.parametrize(
    "control_id",
    ("ADS-AUTH-003", "ADS-AUTH-004"),
)
def test_authentication_controller_assignments(
    policy,
    control_id,
):
    assert policy.assignments[control_id] == (
        ControlScope.DOMAIN_CONTROLLER
    )

    assert policy.evaluate(
        control_id,
        ScopeType.DOMAIN,
    ) == ApplicabilityStatus.NOT_APPLICABLE

    assert policy.evaluate(
        control_id,
        ScopeType.DOMAIN_CONTROLLER,
    ) == ApplicabilityStatus.APPLICABLE


def test_domain_assignments(policy):
    for control_id in DOMAIN_CONTROLS:
        assert policy.assignments[control_id] == (
            ControlScope.DOMAIN
        )


def test_controller_assignments(policy):
    for control_id in CONTROLLER_CONTROLS:
        assert policy.assignments[control_id] == (
            ControlScope.DOMAIN_CONTROLLER
        )


def test_pending_controls_not_assigned(
    monkeypatch,
    inventory,
):
    pending = "ADS-TEST-001"

    monkeypatch.setattr(
        applicability_catalog,
        "PENDING_CONTROLS",
        frozenset({pending}),
    )

    extended_inventory = inventory + (pending,)

    policy = build_default_applicability(
        extended_inventory
    )

    assert pending not in policy.assignments

    assert policy.unclassified_controls(
        extended_inventory
    ) == (pending,)

    for scope_type in ScopeType:
        assert policy.evaluate(
            pending,
            scope_type,
        ) == ApplicabilityStatus.UNCLASSIFIED


@pytest.mark.parametrize(
    "scope_type,applicable,not_applicable",
    (
        (ScopeType.DOMAIN, 137, 13),
        (ScopeType.DOMAIN_CONTROLLER, 13, 137),
        (ScopeType.UNKNOWN, 0, 0),
    ),
)
def test_scope_distribution(
    policy,
    inventory,
    scope_type,
    applicable,
    not_applicable,
):
    statuses = [
        policy.evaluate(control_id, scope_type)
        for control_id in inventory
    ]

    assert statuses.count(
        ApplicabilityStatus.APPLICABLE
    ) == applicable

    assert statuses.count(
        ApplicabilityStatus.NOT_APPLICABLE
    ) == not_applicable

    assert statuses.count(
        ApplicabilityStatus.UNCLASSIFIED
    ) == 150 - applicable - not_applicable


def test_no_shared_assignments(policy):
    assert ControlScope.BOTH not in (
        policy.assignments.values()
    )


def test_duplicate_inventory_rejected(inventory):
    with pytest.raises(ValueError):
        build_default_applicability(
            inventory + (inventory[0],)
        )


def test_empty_inventory_rejected():
    with pytest.raises(ValueError):
        build_default_applicability(())


def test_missing_domain_control_rejected(inventory):
    missing = min(DOMAIN_CONTROLS)

    with pytest.raises(ValueError):
        build_default_applicability(
            tuple(
                control_id
                for control_id in inventory
                if control_id != missing
            )
        )


def test_missing_controller_control_rejected(inventory):
    missing = min(CONTROLLER_CONTROLS)

    with pytest.raises(ValueError):
        build_default_applicability(
            tuple(
                control_id
                for control_id in inventory
                if control_id != missing
            )
        )


def test_missing_pending_control_rejected(
    monkeypatch,
    inventory,
):
    monkeypatch.setattr(
        applicability_catalog,
        "PENDING_CONTROLS",
        frozenset({"ADS-TEST-001"}),
    )

    with pytest.raises(ValueError):
        build_default_applicability(inventory)


def test_unexpected_inventory_control_rejected(inventory):
    with pytest.raises(ValueError):
        build_default_applicability(
            inventory + ("ADS-TEST-999",)
        )


def test_overlapping_domain_controller_controls(
    monkeypatch,
    inventory,
):
    overlapping = min(DOMAIN_CONTROLS)

    monkeypatch.setattr(
        applicability_catalog,
        "CONTROLLER_CONTROLS",
        CONTROLLER_CONTROLS | {overlapping},
    )

    with pytest.raises(ValueError):
        build_default_applicability(inventory)


def test_overlapping_domain_pending_controls(
    monkeypatch,
    inventory,
):
    overlapping = min(DOMAIN_CONTROLS)

    monkeypatch.setattr(
        applicability_catalog,
        "PENDING_CONTROLS",
        PENDING_CONTROLS | {overlapping},
    )

    with pytest.raises(ValueError):
        build_default_applicability(inventory)


def test_overlapping_controller_pending_controls(
    monkeypatch,
    inventory,
):
    overlapping = min(CONTROLLER_CONTROLS)

    monkeypatch.setattr(
        applicability_catalog,
        "PENDING_CONTROLS",
        PENDING_CONTROLS | {overlapping},
    )

    with pytest.raises(ValueError):
        build_default_applicability(inventory)


def test_inventory_order_independence(inventory):
    first = build_default_applicability(inventory)

    second = build_default_applicability(
        tuple(reversed(inventory))
    )

    assert first == second


def test_deterministic_serialization(inventory):
    first = build_default_applicability(inventory)

    second = build_default_applicability(
        tuple(reversed(inventory))
    )

    assert first.model_dump_json() == (
        second.model_dump_json()
    )


def test_independent_catalog_instances(inventory):
    first = build_default_applicability(inventory)
    second = build_default_applicability(inventory)

    assert first == second
    assert first is not second
    assert first.assignments is not second.assignments


def test_catalog_constants_preserved(inventory):
    original = (
        DOMAIN_CONTROLS,
        CONTROLLER_CONTROLS,
        PENDING_CONTROLS,
    )

    build_default_applicability(inventory)

    assert original == (
        applicability_catalog.DOMAIN_CONTROLS,
        applicability_catalog.CONTROLLER_CONTROLS,
        applicability_catalog.PENDING_CONTROLS,
    )


def test_catalog_json_roundtrip(policy):
    restored = type(policy).model_validate_json(
        policy.model_dump_json()
    )

    assert restored == policy



@pytest.mark.parametrize(
    "control_id",
    tuple(
        f"ADS-CS-{index:03d}"
        for index in range(1, 16)
    ),
)
@pytest.mark.parametrize(
    "scope_type,expected",
    (
        (
            ScopeType.DOMAIN,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.NOT_APPLICABLE,
        ),
        (
            ScopeType.UNKNOWN,
            ApplicabilityStatus.UNCLASSIFIED,
        ),
    ),
)
def test_certificate_services_scope_assignments(
    policy,
    control_id,
    scope_type,
    expected,
):
    assert control_id in DOMAIN_CONTROLS
    assert control_id not in CONTROLLER_CONTROLS
    assert control_id not in PENDING_CONTROLS

    assert policy.assignments[control_id] == (
        ControlScope.DOMAIN
    )

    assert policy.evaluate(
        control_id,
        scope_type,
    ) == expected


@pytest.mark.parametrize(
    "control_id",
    tuple(
        f"ADS-ACL-{index:03d}"
        for index in range(1, 13)
    ),
)
@pytest.mark.parametrize(
    "scope_type,expected",
    (
        (
            ScopeType.DOMAIN,
            ApplicabilityStatus.APPLICABLE,
        ),
        (
            ScopeType.DOMAIN_CONTROLLER,
            ApplicabilityStatus.NOT_APPLICABLE,
        ),
        (
            ScopeType.UNKNOWN,
            ApplicabilityStatus.UNCLASSIFIED,
        ),
    ),
)
def test_access_control_scope_assignments(
    policy,
    control_id,
    scope_type,
    expected,
):
    assert control_id in DOMAIN_CONTROLS
    assert control_id not in CONTROLLER_CONTROLS
    assert control_id not in PENDING_CONTROLS

    assert policy.assignments[control_id] == (
        ControlScope.DOMAIN
    )

    assert policy.evaluate(
        control_id,
        scope_type,
    ) == expected
