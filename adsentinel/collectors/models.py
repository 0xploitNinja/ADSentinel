from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from adsentinel.core.configuration import DomainConfiguration


class EvidenceSource(StrEnum):
    OFFLINE_JSON = "offline_json"
    WINDOWS_EXPORT = "windows_export"
    LINUX_EXPORT = "linux_export"
    MANUAL_ATTESTATION = "manual_attestation"


class CollectionStatus(StrEnum):
    SUCCESS = "Success"
    PARTIAL = "Partial"
    UNAVAILABLE = "Unavailable"
    ERROR = "Error"


class EvidenceRecord(BaseModel):
    """Provenance metadata for supplied configuration evidence."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    evidence_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    source: EvidenceSource

    collector_id: str = Field(
        min_length=1,
        max_length=100,
    )

    description: str = Field(
        min_length=1,
        max_length=500,
    )

    sha256: str | None = Field(
        default=None,
        pattern=r"^[a-f0-9]{64}$",
    )

    recorded_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    status: CollectionStatus

    limitations: list[str] = Field(
        default_factory=list
    )


class CollectionResult(BaseModel):
    """Normalized configuration and associated evidence metadata."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    collection_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    collector_id: str = Field(
        min_length=1,
        max_length=100,
    )

    configuration: DomainConfiguration

    evidence: list[EvidenceRecord] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
