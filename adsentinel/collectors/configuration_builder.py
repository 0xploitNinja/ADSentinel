from typing import Any

from pydantic import ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.conflict_resolver import (
    resolve_evidence_reference,
    resolve_field,
)
from adsentinel.collectors.field_inventory import (
    get_configuration_inventory,
)
from adsentinel.collectors.normalization_models import (
    NormalizationResult,
    ResolutionStatus,
)
from adsentinel.core.configuration import DomainConfiguration


def build_normalized_configuration(
    result: NormalizationResult,
) -> DomainConfiguration:
    """Reconstruct configuration from resolved evidence."""

    inventory = set(get_configuration_inventory())

    configuration: dict[str, Any] = {
        "schema_version": "1.0",
        "domain": result.domain,
    }

    seen_fields: set[str] = set()

    for observation in result.observations:
        field_path = observation.field_path

        if field_path not in inventory:
            raise CollectionError(
                "Unknown normalized configuration field."
            )

        if field_path in seen_fields:
            raise CollectionError(
                "Duplicate normalized configuration field."
            )

        seen_fields.add(field_path)

        verified = resolve_field(
            field_path,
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

        if observation.status in (
            ResolutionStatus.CONFLICT,
            ResolutionStatus.UNAVAILABLE,
        ):
            continue

        if observation.resolved_value is None:
            raise CollectionError(
                "Resolved observation has no configuration value."
            )

        section_name, field_name = field_path.split(".", 1)

        section = configuration.setdefault(
            section_name,
            {},
        )

        section[field_name] = observation.resolved_value

        reference = resolve_evidence_reference(
            observation
        )

        if reference is not None:
            references = section.setdefault(
                "evidence_references",
                {},
            )

            references[field_name] = reference

    if seen_fields != inventory:
        raise CollectionError(
            "Normalized configuration inventory is incomplete."
        )

    try:
        return DomainConfiguration.model_validate(
            configuration
        )

    except ValidationError:
        raise CollectionError(
            "Reconstructed configuration failed schema validation."
        ) from None
