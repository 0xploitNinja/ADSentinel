from pathlib import Path
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration import (
    CollectionConfiguration,
)
from adsentinel.collectors.controller_identity import (
    DomainControllerIdentity,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.strict_json import decode_strict_json

MAX_MANIFEST_SIZE = 256 * 1024


class CollectionManifest(BaseModel):
    """Offline collection configuration and evidence scopes."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    configuration: CollectionConfiguration

    evidence_scopes: tuple[EvidenceScope, ...] = Field(
        min_length=1,
        max_length=100,
    )

    @model_validator(mode="after")
    def validate_manifest(self) -> Self:
        sources = self.configuration.sources

        if len(sources) != len(self.evidence_scopes):
            raise ValueError(
                "Every evidence source requires one declared scope."
            )

        domain = self.configuration.scope.domain

        for scope in self.evidence_scopes:
            if scope.domain.casefold() != domain.casefold():
                raise ValueError(
                    "Evidence scope domain does not match assessment domain."
                )

            if scope.scope_type == ScopeType.DOMAIN_CONTROLLER:
                DomainControllerIdentity(
                    domain=scope.domain,
                    fqdn=scope.controller_id,
                )

        return self


def load_collection_manifest(
    path: Path,
) -> CollectionManifest:
    """Load a bounded, strictly validated local JSON manifest."""

    if path.suffix.lower() != ".json":
        raise CollectionError(
            "Collection manifest must be a JSON file."
        )

    try:
        if not path.is_file():
            raise CollectionError(
                "Collection manifest file does not exist."
            )

        with path.open("rb") as handle:
            content = handle.read(MAX_MANIFEST_SIZE + 1)

    except OSError:
        raise CollectionError(
            "Unable to read collection manifest."
        ) from None

    if len(content) > MAX_MANIFEST_SIZE:
        raise CollectionError(
            "Collection manifest exceeds the permitted size."
        )

    try:
        decode_strict_json(content)
        return CollectionManifest.model_validate_json(
            content
        )

    except (ValidationError, ValueError, UnicodeError, RecursionError):
        raise CollectionError(
            "Collection manifest validation failed."
        ) from None
