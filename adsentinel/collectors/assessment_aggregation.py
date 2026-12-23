from dataclasses import dataclass

from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.core.models import (
    AssessmentResult,
    Status,
)


@dataclass(frozen=True, slots=True)
class ScopedAssessment:
    """Assessment result associated with a declared evidence scope."""

    scope: EvidenceScope
    assessment: AssessmentResult

    def __post_init__(self) -> None:
        if self.scope.scope_type == ScopeType.UNKNOWN:
            raise ValueError(
                "Unknown-scope evidence cannot produce an assessment."
            )

        if (
            self.scope.domain.casefold()
            != self.assessment.domain.casefold()
        ):
            raise ValueError(
                "Assessment domain does not match evidence scope."
            )

    @property
    def scope_key(self) -> tuple[str, str, str | None]:
        return self.scope.scope_key

    @property
    def controller_id(self) -> str | None:
        return self.scope.controller_id

    @property
    def is_complete(self) -> bool:
        return self.assessment.is_complete


@dataclass(frozen=True, slots=True)
class AggregatedAssessment:
    """Summary of independently assessed configuration scopes."""

    domain: str
    assessments: tuple[ScopedAssessment, ...]
    unknown_collection_count: int = 0

    def __post_init__(self) -> None:
        if not self.domain.strip():
            raise ValueError("Assessment domain is required.")

        if self.domain != self.domain.strip():
            raise ValueError(
                "Assessment domain contains surrounding whitespace."
            )

        if (
            type(self.unknown_collection_count) is not int
            or self.unknown_collection_count < 0
        ):
            raise ValueError(
                "Unknown collection count must be a nonnegative integer."
            )

        scope_keys = set()

        for scoped in self.assessments:
            if scoped.scope.domain.casefold() != self.domain.casefold():
                raise ValueError(
                    "Scoped assessment belongs to a different domain."
                )

            if scoped.scope_key in scope_keys:
                raise ValueError(
                    "Duplicate assessment scope detected."
                )

            scope_keys.add(scoped.scope_key)

    @property
    def scope_count(self) -> int:
        return len(self.assessments)

    @property
    def controller_count(self) -> int:
        return sum(
            scoped.scope.scope_type == ScopeType.DOMAIN_CONTROLLER
            for scoped in self.assessments
        )

    @property
    def domain_assessment(self) -> ScopedAssessment | None:
        return next(
            (
                scoped
                for scoped in self.assessments
                if scoped.scope.scope_type == ScopeType.DOMAIN
            ),
            None,
        )

    @property
    def controller_assessments(self) -> tuple[ScopedAssessment, ...]:
        return tuple(
            scoped
            for scoped in self.assessments
            if scoped.scope.scope_type == ScopeType.DOMAIN_CONTROLLER
        )

    @property
    def total_checks(self) -> int:
        return sum(
            scoped.assessment.total_checks
            for scoped in self.assessments
        )

    @property
    def status_counts(self) -> dict[str, int]:
        counts = {
            status.value: 0
            for status in Status
        }

        for scoped in self.assessments:
            for finding in scoped.assessment.findings:
                counts[finding.status.value] += 1

        return counts

    @property
    def passed_checks(self) -> int:
        return self.status_counts[Status.PASS.value]

    @property
    def failed_checks(self) -> int:
        return self.status_counts[Status.FAIL.value]

    @property
    def assessed_checks(self) -> int:
        return self.passed_checks + self.failed_checks

    @property
    def applicable_checks(self) -> int:
        return (
            self.total_checks
            - self.status_counts[Status.NOT_APPLICABLE.value]
        )

    @property
    def control_pass_rate(self) -> float | None:
        if self.assessed_checks == 0:
            return None

        return round(
            self.passed_checks / self.assessed_checks * 100,
            2,
        )

    @property
    def assessment_completeness(self) -> float | None:
        if self.applicable_checks == 0:
            return None

        return round(
            self.assessed_checks / self.applicable_checks * 100,
            2,
        )

    @property
    def is_complete(self) -> bool:
        return (
            bool(self.assessments)
            and self.unknown_collection_count == 0
            and all(
                scoped.is_complete
                for scoped in self.assessments
            )
        )
