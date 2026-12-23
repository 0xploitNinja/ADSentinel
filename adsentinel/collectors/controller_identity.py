import re
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)

DNS_LABEL = re.compile(
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
)


class DomainControllerIdentity(BaseModel):
    """Operator-supplied identity of a domain controller."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    domain: str = Field(
        min_length=1,
        max_length=253,
    )

    fqdn: str = Field(
        min_length=1,
        max_length=253,
    )

    @field_validator("domain", "fqdn")
    @classmethod
    def validate_dns_name(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError(
                "DNS identity contains surrounding whitespace."
            )

        labels = value.split(".")

        if len(labels) < 2:
            raise ValueError(
                "A fully qualified DNS identity is required."
            )

        if not all(
            DNS_LABEL.fullmatch(label)
            for label in labels
        ):
            raise ValueError(
                "Invalid DNS identity."
            )

        return value.lower()

    @model_validator(mode="after")
    def validate_domain_membership(self) -> Self:
        if not self.fqdn.endswith(f".{self.domain}"):
            raise ValueError(
                "Controller DNS identity is outside the declared domain."
            )

        return self

    @property
    def hostname(self) -> str:
        return self.fqdn.split(".", 1)[0]

    @property
    def identity_key(self) -> tuple[str, str]:
        return (
            self.domain,
            self.fqdn,
        )

    def to_evidence_scope(self) -> EvidenceScope:
        return EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=self.domain,
            controller_id=self.fqdn,
        )
