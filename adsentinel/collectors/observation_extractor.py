from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
)
from adsentinel.collectors.normalization_models import (
    EvidenceObservation,
)


def extract_observations(
    collection: CollectionResult,
) -> tuple[EvidenceObservation, ...]:
    """Extract configuration observations with evidence provenance."""

    if len(collection.evidence) != 1:
        raise CollectionError(
            "Observation extraction requires exactly one evidence record."
        )

    evidence = collection.evidence[0]

    if evidence.collector_id != collection.collector_id:
        raise CollectionError(
            "Evidence collector identity is inconsistent."
        )

    if evidence.status not in (
        CollectionStatus.SUCCESS,
        CollectionStatus.PARTIAL,
    ):
        raise CollectionError(
            "Evidence is unavailable for observation extraction."
        )

    configuration = collection.configuration.model_dump(
        exclude_none=True,
        exclude={"domain", "schema_version"},
    )

    observations: list[EvidenceObservation] = []

    for section_name, section in sorted(configuration.items()):
        if not isinstance(section, dict):
            raise CollectionError(
                "Unexpected configuration section format."
            )

        references = section.get(
            "evidence_references",
            {},
        )

        if not isinstance(references, dict):
            raise CollectionError(
                "Invalid evidence reference container."
            )

        for field_name, value in sorted(section.items()):
            if field_name == "evidence_references":
                continue

            if value is None:
                continue

            if type(value) not in (bool, int, str):
                raise CollectionError(
                    "Unsupported configuration observation type."
                )

            reference = references.get(field_name)

            if reference is not None:
                if not isinstance(reference, str):
                    raise CollectionError(
                        "Invalid manual evidence reference type."
                    )

                if len(reference) > 1000:
                    raise CollectionError(
                        "Manual evidence reference exceeds size limit."
                    )

                if not reference.strip():
                    reference = None

            observations.append(
                EvidenceObservation(
                    field_path=f"{section_name}.{field_name}",
                    value=value,
                    evidence_id=evidence.evidence_id,
                    collection_id=collection.collection_id,
                    collector_id=collection.collector_id,
                    evidence_reference=reference,
                )
            )

    return tuple(observations)
