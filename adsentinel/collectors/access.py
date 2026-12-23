from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class AccessMode(StrEnum):
    """Supported evidence access modes."""

    OFFLINE = "offline"
    ADMINISTRATOR_EXPORT = "administrator_export"


class AccessPolicy(BaseModel):
    """Security requirements for authorized evidence collection."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    mode: AccessMode = AccessMode.OFFLINE

    authorization_reference: str = Field(
        min_length=1,
        max_length=200,
    )

    read_only: bool = True
    least_privilege: bool = True
    credential_storage_allowed: bool = False

    def validate_security_requirements(self) -> None:
        """Reject unsafe collection policy settings."""

        if not self.authorization_reference.strip():
            raise ValueError(
                "Assessment authorization reference is required."
            )

        if not self.read_only:
            raise ValueError(
                "ADSentinel requires read-only access."
            )

        if not self.least_privilege:
            raise ValueError(
                "Least-privilege access is required."
            )

        if self.credential_storage_allowed:
            raise ValueError(
                "Credential storage is prohibited."
            )
