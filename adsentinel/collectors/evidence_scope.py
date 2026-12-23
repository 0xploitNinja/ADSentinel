from enum import StrEnum
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


class ScopeType(StrEnum):
    DOMAIN = "domain"
    DOMAIN_CONTROLLER = "domain_controller"
    UNKNOWN = "unknown"


class EvidenceScope(BaseModel):
    """Operator-declared scope of supplied configuration evidence."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    scope_type: ScopeType

    domain: str = Field(
        min_length=1,
        max_length=253,
    )

    controller_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=253,
    )

    @field_validator("domain", "controller_id")
    @classmethod
    def validate_identity(
        cls,
        value: str | None,
    ) -> str | None:
        if value is None:
            return None

        if not value.strip():
            raise ValueError(
                "Evidence scope identity must not be blank."
            )

        if value != value.strip():
            raise ValueError(
                "Evidence scope identity contains surrounding whitespace."
            )

        return value

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if self.scope_type == ScopeType.DOMAIN_CONTROLLER:
            if self.controller_id is None:
                raise ValueError(
                    "Controller-scoped evidence requires a controller identity."
                )

        elif self.controller_id is not None:
            raise ValueError(
                "Controller identity is only valid for controller-scoped evidence."
            )

        return self

    @property
    def scope_key(self) -> tuple[str, str, str | None]:
        """Return a case-insensitive evidence grouping key."""

        return (
            self.scope_type.value,
            self.domain.casefold(),
            (
                self.controller_id.casefold()
                if self.controller_id is not None
                else None
            ),
        )
