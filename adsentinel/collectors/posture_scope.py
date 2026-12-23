"""Explicit, evidence-referenced applicability declarations for certificate services."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from adsentinel.collectors.base import CollectionError
from adsentinel.core.baseline import CertificateServicesBaseline, SecurityBaseline


class CertificateServicesScope(BaseModel):
    """Declared applicability; absence alone does not exclude all certificate controls."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    status: Literal["present", "absent", "unknown"] = "unknown"
    evidence_reference: str | None = Field(default=None, min_length=1, max_length=200)
    excluded_controls: tuple[str, ...] = Field(default=(), max_length=15)

    @model_validator(mode="after")
    def validate_declaration(self) -> Self:
        if self.status != "unknown" and (
            self.evidence_reference is None or not self.evidence_reference.strip()
        ):
            raise ValueError("A scope assertion requires an evidence reference.")
        if self.excluded_controls and self.status != "absent":
            raise ValueError("Only confirmed-absent scope accepts approved exclusions.")
        allowed = set(CertificateServicesBaseline.model_fields)
        keys = self.excluded_controls
        if len(keys) != len(set(keys)) or not set(keys) <= allowed:
            raise ValueError("Invalid or duplicate certificate control exclusions.")
        return self


def effective_baseline(
    policy: SecurityBaseline,
    declared: CertificateServicesScope | None,
    supplied: CertificateServicesScope | None,
    *,
    accept_source_applicability: bool,
) -> tuple[SecurityBaseline, dict]:
    """Reconcile operator-approved declarations, preserving unconfirmed requirements."""
    if (
        declared is not None and supplied is not None and accept_source_applicability
        and declared.status != "unknown" and supplied.status != "unknown"
        and (declared.status != supplied.status
             or set(declared.excluded_controls) != set(supplied.excluded_controls))
    ):
        raise CollectionError("Certificate service scope declarations conflict.")
    scope = declared
    origin = "profile" if declared is not None else "unknown"
    if (declared is None or declared.status == "unknown") and accept_source_applicability and supplied is not None:
        scope = supplied
        origin = "approved_source"
    scope = scope or CertificateServicesScope()
    changes = {name: False for name in scope.excluded_controls}
    if changes:
        policy = SecurityBaseline.model_validate({
            **policy.model_dump(),
            "certificate_services": {
                **policy.certificate_services.model_dump(),
                **changes,
            },
        })
    summary = {
        "status": scope.status,
        "origin": origin,
        "approved_exclusions": list(scope.excluded_controls),
        "scope_evidence_reference": scope.evidence_reference,
        "independently_verified": False,
        "unconfirmed_controls_excluded": False,
        "source_declaration_accepted": origin == "approved_source",
    }
    return policy, summary
