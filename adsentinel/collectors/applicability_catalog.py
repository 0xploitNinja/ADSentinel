from adsentinel.collectors.control_applicability import (
    ControlApplicability,
    ControlScope,
)
from adsentinel.core.assurance_catalog import ASSURANCE_IDS

CATALOG_VERSION = "0.6.0-draft"


DOMAIN_CONTROLS = frozenset({
    "ADS-PWD-001",
    "ADS-PWD-002",
    "ADS-PWD-003",
    "ADS-PWD-004",
    "ADS-LCK-001",
    "ADS-LCK-002",
    "ADS-LCK-003",
    "ADS-AGE-001",
    "ADS-AGE-002",
    "ADS-AGE-003",
    "ADS-ACC-001",
    "ADS-ACC-002",
    "ADS-ACC-003",
    "ADS-ACC-004",
    "ADS-ACC-005",
    "ADS-ACC-006",
    "ADS-ACC-007",
    "ADS-ACC-008",
    "ADS-PRV-001",
    "ADS-PRV-002",
    "ADS-PRV-003",
    "ADS-PRV-004",
    "ADS-PRV-005",
    "ADS-PRV-006",
    "ADS-PRV-007",
    "ADS-SVC-001",
    "ADS-SVC-002",
    "ADS-SVC-003",
    "ADS-SVC-004",
    "ADS-SVC-005",
    "ADS-GPO-001",
    "ADS-GPO-002",
    "ADS-GPO-003",
    "ADS-GPO-004",
    "ADS-GPO-005",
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
    "ADS-DC-005",
    "ADS-LOG-004",
    "ADS-CS-001",
    "ADS-CS-002",
    "ADS-CS-003",
    "ADS-CS-004",
    "ADS-CS-005",
    "ADS-CS-006",
    "ADS-CS-007",
    "ADS-CS-008",
    "ADS-CS-009",
    "ADS-CS-010",
    "ADS-CS-011",
    "ADS-CS-012",
    "ADS-CS-013",
    "ADS-CS-014",
    "ADS-CS-015",
    "ADS-ACL-001",
    "ADS-ACL-002",
    "ADS-ACL-003",
    "ADS-ACL-004",
    "ADS-ACL-005",
    "ADS-ACL-006",
    "ADS-ACL-007",
    "ADS-ACL-008",
    "ADS-ACL-009",
    "ADS-ACL-010",
    "ADS-ACL-011",
    "ADS-ACL-012",
}) | ASSURANCE_IDS


CONTROLLER_CONTROLS = frozenset({
    "ADS-AUTH-001",
    "ADS-AUTH-002",
    "ADS-AUTH-003",
    "ADS-AUTH-004",
    "ADS-AUTH-005",
    "ADS-AUTH-006",
    "ADS-DC-001",
    "ADS-DC-002",
    "ADS-DC-003",
    "ADS-DC-004",
    "ADS-LOG-001",
    "ADS-LOG-002",
    "ADS-LOG-003",
})


PENDING_CONTROLS: frozenset[str] = frozenset()


def build_default_applicability(
    control_ids: tuple[str, ...],
) -> ControlApplicability:
    """Build the draft scope policy for the supplied control inventory."""

    if (
        DOMAIN_CONTROLS & CONTROLLER_CONTROLS
        or DOMAIN_CONTROLS & PENDING_CONTROLS
        or CONTROLLER_CONTROLS & PENDING_CONTROLS
    ):
        raise ValueError(
            "Overlapping control applicability classifications."
        )

    assignments = {
        control_id: ControlScope.DOMAIN
        for control_id in sorted(DOMAIN_CONTROLS)
    }

    assignments.update({
        control_id: ControlScope.DOMAIN_CONTROLLER
        for control_id in sorted(CONTROLLER_CONTROLS)
    })

    policy = ControlApplicability(
        policy_version=CATALOG_VERSION,
        assignments=assignments,
    )

    policy.validate_inventory(control_ids)

    unclassified = set(
        policy.unclassified_controls(control_ids)
    )

    if unclassified != PENDING_CONTROLS:
        raise ValueError(
            "Control inventory differs from the reviewed draft catalog."
        )

    return policy
