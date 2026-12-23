from dataclasses import dataclass
from datetime import datetime

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration_builder import (
    build_normalized_configuration,
)
from adsentinel.collectors.conflict_resolver import (
    normalize_collections,
)
from adsentinel.collectors.evidence_grouping import (
    EvidenceGroup,
    ScopeKey,
    group_collections,
)
from adsentinel.collectors.evidence_scope import ScopeType
from adsentinel.collectors.models import EvidenceRecord
from adsentinel.collectors.normalization_models import (
    NormalizationResult,
)
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.configuration import DomainConfiguration


@dataclass(frozen=True, slots=True)
class CollectionProvenance:
    """Original metadata retained for an assessed collection."""

    collection_id: str
    collector_id: str
    timestamp: datetime
    evidence: tuple[EvidenceRecord, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ScopedNormalization:
    """Independent normalization result for one evidence scope."""

    scope_key: ScopeKey
    normalization: NormalizationResult
    configuration: DomainConfiguration
    collection_ids: tuple[str, ...]
    provenance: tuple[CollectionProvenance, ...] = ()

    @property
    def scope_type(self) -> ScopeType:
        return ScopeType(self.scope_key[0])

    @property
    def domain(self) -> str:
        return self.scope_key[1]

    @property
    def controller_id(self) -> str | None:
        return self.scope_key[2]

    @property
    def conflict_count(self) -> int:
        return self.normalization.conflict_count

    @property
    def resolved_count(self) -> int:
        return self.normalization.resolved_count

    @property
    def unavailable_count(self) -> int:
        return self.normalization.unavailable_count


@dataclass(frozen=True, slots=True)
class ScopedNormalizationResult:
    """Normalized configurations separated by evidence scope."""

    domain: str
    results: tuple[ScopedNormalization, ...]
    unknown_collections: tuple[ScopedCollection, ...]

    @property
    def group_count(self) -> int:
        return len(self.results)

    @property
    def controller_count(self) -> int:
        return sum(
            result.scope_type == ScopeType.DOMAIN_CONTROLLER
            for result in self.results
        )

    @property
    def unknown_count(self) -> int:
        return len(self.unknown_collections)

    @property
    def total_conflicts(self) -> int:
        return sum(
            result.conflict_count
            for result in self.results
        )

    @property
    def domain_result(self) -> ScopedNormalization | None:
        return next(
            (
                result
                for result in self.results
                if result.scope_type == ScopeType.DOMAIN
            ),
            None,
        )


def normalize_group(
    group: EvidenceGroup,
) -> ScopedNormalization:
    """Normalize evidence belonging to exactly one declared scope."""

    if not group.collections:
        raise CollectionError(
            "Cannot normalize an empty evidence group."
        )

    if group.scope_type == ScopeType.UNKNOWN:
        raise CollectionError(
            "Unknown-scope evidence cannot be normalized."
        )

    if any(
        scoped.scope_key != group.scope_key
        for scoped in group.collections
    ):
        raise CollectionError(
            "Evidence group contains inconsistent scopes."
        )

    collections = tuple(
        scoped.collection
        for scoped in group.collections
    )

    normalized = normalize_collections(
        collections,
        domain=group.domain,
    )

    configuration = build_normalized_configuration(
        normalized
    )

    return ScopedNormalization(
        scope_key=group.scope_key,
        normalization=normalized,
        configuration=configuration,
        collection_ids=tuple(
            scoped.collection_id
            for scoped in group.collections
        ),
        provenance=tuple(
            CollectionProvenance(
                collection_id=collection.collection_id,
                collector_id=collection.collector_id,
                timestamp=collection.timestamp,
                evidence=tuple(
                    record.model_copy(deep=True)
                    for record in collection.evidence
                ),
                warnings=tuple(collection.warnings),
            )
            for collection in collections
        ),
    )


def normalize_scoped_collections(
    collections: tuple[ScopedCollection, ...],
    *,
    domain: str,
) -> ScopedNormalizationResult:
    """Group and independently normalize supplied evidence."""

    grouped = group_collections(
        collections,
        domain=domain,
    )

    results = tuple(
        normalize_group(group)
        for group in grouped.groups
    )

    return ScopedNormalizationResult(
        domain=grouped.domain,
        results=results,
        unknown_collections=grouped.unknown_collections,
    )
