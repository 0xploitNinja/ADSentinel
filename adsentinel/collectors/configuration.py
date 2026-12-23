from enum import StrEnum
from pathlib import Path
from typing import Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from adsentinel.collectors.access import AccessPolicy
from adsentinel.collectors.models import EvidenceSource


class CollectionMode(StrEnum):
    OFFLINE = "offline"
    HYBRID = "hybrid"


class Platform(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    UNKNOWN = "unknown"


class AssessmentScope(BaseModel):
    """Declared scope of an authorized assessment."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    domain: str = Field(
        min_length=1,
        max_length=253,
    )

    authorization_reference: str = Field(
        min_length=1,
        max_length=200,
    )

    @field_validator("domain", "authorization_reference")
    @classmethod
    def validate_nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError(
                "Scope fields must not be blank."
            )

        if value != value.strip():
            raise ValueError(
                "Scope fields must not contain surrounding whitespace."
            )

        return value


class EvidenceInput(BaseModel):
    """An explicitly supplied configuration evidence source."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    source: EvidenceSource
    path: Path
    platform: Platform = Platform.UNKNOWN

    @model_validator(mode="after")
    def validate_platform(self) -> Self:
        expected_platforms = {
            EvidenceSource.WINDOWS_EXPORT: Platform.WINDOWS,
            EvidenceSource.LINUX_EXPORT: Platform.LINUX,
        }

        expected = expected_platforms.get(self.source)

        if expected is not None and self.platform not in (
            expected,
            Platform.UNKNOWN,
        ):
            raise ValueError(
                "Evidence source and platform are inconsistent."
            )

        return self


class CollectionConfiguration(BaseModel):
    """Configuration for authorized evidence processing."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    schema_version: Literal["1.0"] = "1.0"

    mode: CollectionMode = CollectionMode.OFFLINE

    scope: AssessmentScope

    access_policy: AccessPolicy

    sources: tuple[EvidenceInput, ...] = Field(
        min_length=1,
        max_length=100,
    )

    @model_validator(mode="after")
    def validate_collection(self) -> Self:
        self.access_policy.validate_security_requirements()

        if (
            self.scope.authorization_reference
            != self.access_policy.authorization_reference
        ):
            raise ValueError(
                "Authorization references do not match."
            )

        seen_paths: set[Path] = set()

        for evidence in self.sources:
            if evidence.path in seen_paths:
                raise ValueError(
                    "Duplicate evidence input detected."
                )

            seen_paths.add(evidence.path)

        if self.mode == CollectionMode.HYBRID:
            raise ValueError(
                "Hybrid collection is not implemented."
            )

        return self
