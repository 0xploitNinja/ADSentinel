from enum import StrEnum

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)

from adsentinel.collectors.evidence_scope import ScopeType


class ControlScope(StrEnum):
    DOMAIN = "domain"
    DOMAIN_CONTROLLER = "domain_controller"
    BOTH = "both"


class ApplicabilityStatus(StrEnum):
    APPLICABLE = "Applicable"
    NOT_APPLICABLE = "Not Applicable"
    UNCLASSIFIED = "Unclassified"


class ControlApplicability(BaseModel):
    """Explicitly reviewed scope assignments for security controls."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    policy_version: str = Field(
        min_length=1,
        max_length=50,
    )

    assignments: dict[str, ControlScope] = Field(
        default_factory=dict,
    )

    @field_validator("assignments")
    @classmethod
    def validate_assignments(
        cls,
        assignments: dict[str, ControlScope],
    ) -> dict[str, ControlScope]:
        for control_id in assignments:
            if (
                not control_id.startswith("ADS-")
                or control_id != control_id.strip()
                or len(control_id) <= 4
            ):
                raise ValueError(
                    "Invalid security control identifier."
                )

        return assignments

    def evaluate(
        self,
        control_id: str,
        scope_type: ScopeType,
    ) -> ApplicabilityStatus:
        """Determine applicability without modifying assessment results."""

        if scope_type == ScopeType.UNKNOWN:
            return ApplicabilityStatus.UNCLASSIFIED

        assignment = self.assignments.get(control_id)

        if assignment is None:
            return ApplicabilityStatus.UNCLASSIFIED

        if assignment == ControlScope.BOTH:
            return ApplicabilityStatus.APPLICABLE

        if assignment.value == scope_type.value:
            return ApplicabilityStatus.APPLICABLE

        return ApplicabilityStatus.NOT_APPLICABLE

    def validate_inventory(
        self,
        control_ids: tuple[str, ...],
    ) -> None:
        """Reject assignments referencing unknown security controls."""

        inventory = set(control_ids)

        if len(inventory) != len(control_ids):
            raise ValueError(
                "Duplicate control identifiers in inventory."
            )

        unknown = set(self.assignments) - inventory

        if unknown:
            raise ValueError(
                "Applicability policy references unknown controls."
            )

    def unclassified_controls(
        self,
        control_ids: tuple[str, ...],
    ) -> tuple[str, ...]:
        self.validate_inventory(control_ids)

        return tuple(
            sorted(
                set(control_ids) - set(self.assignments)
            )
        )
