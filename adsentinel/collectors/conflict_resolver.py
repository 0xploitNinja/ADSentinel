from collections import defaultdict

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.field_inventory import (
    get_configuration_inventory,
)
from adsentinel.collectors.models import CollectionResult
from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
    NormalizationResult,
    NormalizedObservation,
    ResolutionStatus,
)
from adsentinel.collectors.observation_extractor import (
    extract_observations,
)


def resolve_field(
    field_path: str,
    observations: tuple[EvidenceObservation, ...],
) -> NormalizedObservation:
    """Resolve observations without silently overriding conflicts."""

    if any(
        observation.field_path != field_path
        for observation in observations
    ):
        raise CollectionError(
            "Observation field identity is inconsistent."
        )

    if not observations:
        return NormalizedObservation(
            field_path=field_path,
            status=ResolutionStatus.UNAVAILABLE,
            reason="No configuration evidence was supplied.",
        )

    evidence_ids = {
        observation.evidence_id
        for observation in observations
    }

    if len(evidence_ids) != len(observations):
        raise CollectionError(
            "Duplicate evidence observations detected."
        )

    values = {
        (type(observation.value), observation.value)
        for observation in observations
    }

    if len(values) > 1:
        return NormalizedObservation(
            field_path=field_path,
            status=ResolutionStatus.CONFLICT,
            observations=observations,
            reason="Evidence sources report conflicting values.",
        )

    if len(observations) == 1:
        status = ResolutionStatus.SINGLE_SOURCE
        reason = "Only one evidence record supplies this value."

    else:
        status = ResolutionStatus.CONSISTENT
        reason = "Supplied evidence records report the same value."

    return NormalizedObservation(
        field_path=field_path,
        status=status,
        resolved_value=observations[0].value,
        observations=observations,
        reason=reason,
    )



def resolve_evidence_reference(
    observation: NormalizedObservation,
) -> str | None:
    """Resolve manual evidence references conservatively."""

    verified = resolve_field(
        observation.field_path,
        observation.observations,
    )

    if (
        verified.status != observation.status
        or type(verified.resolved_value)
        is not type(observation.resolved_value)
        or verified.resolved_value
        != observation.resolved_value
    ):
        raise CollectionError(
            "Normalized observation state is inconsistent."
        )

    if verified.status not in (
        ResolutionStatus.CONSISTENT,
        ResolutionStatus.SINGLE_SOURCE,
    ):
        return None

    references = tuple(
        item.evidence_reference
        for item in verified.observations
    )

    if not references:
        return None

    if any(
        reference is None or not reference.strip()
        for reference in references
    ):
        return None

    if len(set(references)) != 1:
        return None

    return references[0]


def normalize_collections(
    collections: tuple[CollectionResult, ...],
    *,
    domain: str,
) -> NormalizationResult:
    """Normalize supplied configuration evidence."""

    if not collections:
        raise CollectionError(
            "At least one collection result is required."
        )

    if not domain.strip():
        raise CollectionError(
            "Assessment domain is required."
        )

    inventory = get_configuration_inventory()
    known_fields = set(inventory)

    grouped: dict[str, list[EvidenceObservation]] = defaultdict(list)

    collection_ids: set[str] = set()
    evidence_ids: set[str] = set()

    for collection in collections:
        if collection.configuration.domain.casefold() != domain.casefold():
            raise CollectionError(
                "Collection domain does not match assessment scope."
            )

        if collection.collection_id in collection_ids:
            raise CollectionError(
                "Duplicate collection result detected."
            )

        collection_ids.add(collection.collection_id)

        observations = extract_observations(collection)

        for evidence in collection.evidence:
            if evidence.evidence_id in evidence_ids:
                raise CollectionError(
                    "Duplicate evidence identity detected."
                )

            evidence_ids.add(evidence.evidence_id)

        for observation in observations:
            if observation.field_path not in known_fields:
                raise CollectionError(
                    "Unknown configuration observation field."
                )

            grouped[observation.field_path].append(
                observation
            )

    resolved = tuple(
        resolve_field(
            field_path,
            tuple(grouped.get(field_path, [])),
        )
        for field_path in inventory
    )

    return NormalizationResult(
        domain=domain,
        observations=resolved,
    )
