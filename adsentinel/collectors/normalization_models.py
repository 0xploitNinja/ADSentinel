from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class ResolutionStatus(StrEnum):
    """Resolution state of a configuration observation."""

    CONSISTENT = "Consistent"
    SINGLE_SOURCE = "Single Source"
    CONFLICT = "Conflict"
    UNAVAILABLE = "Unavailable"


class EvidenceObservation(BaseModel):
    """A configuration value linked to its evidence source."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    field_path: str = Field(
        min_length=1,
        max_length=300,
    )

    value: bool | int | str

    evidence_id: str = Field(
        min_length=1,
        max_length=100,
    )

    collection_id: str = Field(
        min_length=1,
        max_length=100,
    )

    collector_id: str = Field(
        min_length=1,
        max_length=100,
    )

    evidence_reference: str | None = Field(
        default=None,
        min_length=1,
        max_length=1000,
    )


class NormalizedObservation(BaseModel):
    """Resolution result for a configuration field."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    field_path: str = Field(
        min_length=1,
        max_length=300,
    )

    status: ResolutionStatus

    resolved_value: bool | int | str | None = None

    observations: tuple[EvidenceObservation, ...] = ()

    reason: str = Field(
        default="",
        max_length=1000,
    )


class NormalizationResult(BaseModel):
    """Normalized configuration observations for an assessment."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    normalization_id: str = Field(
        default_factory=lambda: str(uuid4()),
    )

    domain: str = Field(
        min_length=1,
        max_length=253,
    )

    observations: tuple[NormalizedObservation, ...] = ()

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
    )

    @property
    def total_fields(self) -> int:
        return len(self.observations)

    @property
    def conflict_count(self) -> int:
        return sum(
            observation.status == ResolutionStatus.CONFLICT
            for observation in self.observations
        )

    @property
    def unavailable_count(self) -> int:
        return sum(
            observation.status == ResolutionStatus.UNAVAILABLE
            for observation in self.observations
        )

    @property
    def resolved_count(self) -> int:
        return sum(
            observation.status in (
                ResolutionStatus.CONSISTENT,
                ResolutionStatus.SINGLE_SOURCE,
            )
            for observation in self.observations
        )
