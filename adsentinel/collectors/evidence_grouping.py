from collections import defaultdict
from dataclasses import dataclass

from pydantic import ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.evidence_scope import ScopeType
from adsentinel.collectors.scoped_collection import ScopedCollection

ScopeKey = tuple[str, str, str | None]


@dataclass(frozen=True, slots=True)
class EvidenceGroup:
    """Configuration evidence belonging to one declared scope."""

    scope_key: ScopeKey
    collections: tuple[ScopedCollection, ...]

    @property
    def collection_count(self) -> int:
        return len(self.collections)

    @property
    def scope_type(self) -> ScopeType:
        return ScopeType(self.scope_key[0])

    @property
    def domain(self) -> str:
        return self.scope_key[1]

    @property
    def controller_id(self) -> str | None:
        return self.scope_key[2]


@dataclass(frozen=True, slots=True)
class GroupingResult:
    """Separated assessment groups and unclassified evidence."""

    domain: str
    groups: tuple[EvidenceGroup, ...]
    unknown_collections: tuple[ScopedCollection, ...]

    @property
    def group_count(self) -> int:
        return len(self.groups)

    @property
    def controller_count(self) -> int:
        return sum(
            group.scope_type == ScopeType.DOMAIN_CONTROLLER
            for group in self.groups
        )

    @property
    def unknown_count(self) -> int:
        return len(self.unknown_collections)

    @property
    def total_collections(self) -> int:
        return (
            sum(
                group.collection_count
                for group in self.groups
            )
            + self.unknown_count
        )


def group_collections(
    collections: tuple[ScopedCollection, ...],
    *,
    domain: str,
) -> GroupingResult:
    """Group supplied evidence without mixing declared scopes."""

    if not collections:
        raise CollectionError(
            "At least one scoped collection is required."
        )

    if not domain.strip() or domain != domain.strip():
        raise CollectionError(
            "A valid assessment domain is required."
        )

    normalized_domain = domain.casefold()

    grouped: dict[
        ScopeKey,
        list[ScopedCollection],
    ] = defaultdict(list)

    unknown: list[ScopedCollection] = []

    collection_ids: set[str] = set()
    evidence_ids: set[str] = set()

    for scoped in collections:
        try:
            validated = ScopedCollection.model_validate_json(
                scoped.model_dump_json()
            )
        except ValidationError:
            raise CollectionError(
                "Scoped collection validation failed."
            ) from None

        if validated.scope.domain.casefold() != normalized_domain:
            raise CollectionError(
                "Evidence scope does not match assessment domain."
            )

        if validated.collection_id in collection_ids:
            raise CollectionError(
                "Duplicate scoped collection detected."
            )

        collection_ids.add(validated.collection_id)

        for evidence in validated.collection.evidence:
            if evidence.evidence_id in evidence_ids:
                raise CollectionError(
                    "Duplicate evidence identity detected."
                )

            evidence_ids.add(evidence.evidence_id)

        if validated.is_unknown_scoped:
            unknown.append(validated)
            continue

        grouped[validated.scope_key].append(validated)

    groups = tuple(
        EvidenceGroup(
            scope_key=key,
            collections=tuple(grouped[key]),
        )
        for key in sorted(grouped)
    )

    return GroupingResult(
        domain=normalized_domain,
        groups=groups,
        unknown_collections=tuple(unknown),
    )
