from dataclasses import dataclass
from enum import StrEnum

from adsentinel.collectors.normalization_models import ResolutionStatus


class ConsistencyStatus(StrEnum):
    CONSISTENT = "Consistent"
    INCONSISTENT = "Inconsistent"
    INSUFFICIENT_EVIDENCE = "Insufficient Evidence"
    UNRESOLVED = "Unresolved"


@dataclass(frozen=True, slots=True)
class ComparisonObservation:
    """Normalized value from one declared evidence scope."""

    scope_id: str
    status: ResolutionStatus
    value: bool | int | str | None


@dataclass(frozen=True, slots=True)
class ConsistencyResult:
    """Descriptive comparison of supplied configuration values."""

    field_path: str
    status: ConsistencyStatus
    observations: tuple[ComparisonObservation, ...]
    reason: str

    @property
    def comparable_count(self) -> int:
        return sum(
            observation.status in (
                ResolutionStatus.CONSISTENT,
                ResolutionStatus.SINGLE_SOURCE,
            )
            and observation.value is not None
            for observation in self.observations
        )

    @property
    def unavailable_count(self) -> int:
        return sum(
            observation.status == ResolutionStatus.UNAVAILABLE
            for observation in self.observations
        )


def compare_observations(
    field_path: str,
    observations: tuple[ComparisonObservation, ...],
) -> ConsistencyResult:
    """Compare explicitly selected, comparable configuration evidence."""

    if not field_path.strip():
        raise ValueError("Comparison field is required.")

    scope_ids: set[str] = set()

    for observation in observations:
        if not observation.scope_id.strip():
            raise ValueError("Comparison scope identity is required.")

        scope_id = observation.scope_id.casefold()

        if scope_id in scope_ids:
            raise ValueError("Duplicate comparison scope.")

        scope_ids.add(scope_id)

        if observation.status in (
            ResolutionStatus.CONSISTENT,
            ResolutionStatus.SINGLE_SOURCE,
        ):
            if type(observation.value) not in (bool, int, str):
                raise ValueError("Resolved comparison value is invalid.")

        elif observation.value is not None:
            raise ValueError("Unresolved observation contains a value.")

    if any(
        observation.status == ResolutionStatus.CONFLICT
        for observation in observations
    ):
        return ConsistencyResult(
            field_path=field_path,
            status=ConsistencyStatus.UNRESOLVED,
            observations=observations,
            reason="At least one supplied observation is unresolved.",
        )

    comparable = tuple(
        observation
        for observation in observations
        if observation.status in (
            ResolutionStatus.CONSISTENT,
            ResolutionStatus.SINGLE_SOURCE,
        )
    )

    values = {
        (type(observation.value), observation.value)
        for observation in comparable
    }

    if len(values) > 1:
        status = ConsistencyStatus.INCONSISTENT
        reason = "Comparable supplied values differ."

    elif (
        len(comparable) < 2
        or len(comparable) != len(observations)
    ):
        status = ConsistencyStatus.INSUFFICIENT_EVIDENCE
        reason = "Comparable evidence is incomplete."

    else:
        status = ConsistencyStatus.CONSISTENT
        reason = "All supplied comparable values agree."

    return ConsistencyResult(
        field_path=field_path,
        status=status,
        observations=observations,
        reason=reason,
    )
