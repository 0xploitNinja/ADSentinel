from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    model_validator,
)

from adsentinel.collectors.controller_identity import (
    DomainControllerIdentity,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.models import CollectionResult


class ScopedCollection(BaseModel):
    """Associate supplied configuration evidence with a declared scope."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    scope: EvidenceScope

    collection: CollectionResult

    @model_validator(mode="after")
    def validate_collection_scope(self) -> Self:
        if (
            self.scope.domain.casefold()
            != self.collection.configuration.domain.casefold()
        ):
            raise ValueError(
                "Collection domain does not match evidence scope."
            )

        if self.scope.scope_type == ScopeType.DOMAIN_CONTROLLER:
            controller = DomainControllerIdentity(
                domain=self.scope.domain,
                fqdn=self.scope.controller_id,
            )

            if (
                controller.to_evidence_scope().scope_key
                != self.scope.scope_key
            ):
                raise ValueError(
                    "Controller identity does not match evidence scope."
                )

        return self

    @property
    def scope_key(self) -> tuple[str, str, str | None]:
        return self.scope.scope_key

    @property
    def collection_id(self) -> str:
        return self.collection.collection_id

    @property
    def is_domain_scoped(self) -> bool:
        return self.scope.scope_type == ScopeType.DOMAIN

    @property
    def is_controller_scoped(self) -> bool:
        return self.scope.scope_type == ScopeType.DOMAIN_CONTROLLER

    @property
    def is_unknown_scoped(self) -> bool:
        return self.scope.scope_type == ScopeType.UNKNOWN
