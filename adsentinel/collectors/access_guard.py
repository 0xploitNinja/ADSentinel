from pathlib import Path

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration import (
    CollectionConfiguration,
    CollectionMode,
)
from adsentinel.collectors.models import EvidenceSource

SUPPORTED_EXTENSIONS = {
    EvidenceSource.WINDOWS_EXPORT: ".inf",
    EvidenceSource.LINUX_EXPORT: ".json",
    EvidenceSource.OFFLINE_JSON: ".json",
}


def validate_collection_access(
    configuration: CollectionConfiguration,
) -> tuple[Path, ...]:
    """Validate declared access requirements and local evidence inputs."""

    try:
        configuration.access_policy.validate_security_requirements()

    except ValueError:
        raise CollectionError(
            "Collection access policy validation failed."
        ) from None

    if configuration.mode != CollectionMode.OFFLINE:
        raise CollectionError(
            "Unsupported collection mode."
        )

    if (
        configuration.scope.authorization_reference
        != configuration.access_policy.authorization_reference
    ):
        raise CollectionError(
            "Assessment authorization references do not match."
        )

    validated_paths: list[Path] = []

    for evidence in configuration.sources:
        expected_extension = SUPPORTED_EXTENSIONS.get(
            evidence.source
        )

        if expected_extension is None:
            raise CollectionError(
                "Unsupported evidence source."
            )

        if evidence.path.suffix.lower() != expected_extension:
            raise CollectionError(
                "Evidence file extension does not match source type."
            )

        try:
            resolved = evidence.path.resolve(strict=True)

            if not resolved.is_file():
                raise CollectionError(
                    "Evidence source must be a regular file."
                )

            if resolved.suffix.lower() != expected_extension:
                raise CollectionError(
                    "Resolved evidence file has an unsupported extension."
                )

            for previous in validated_paths:
                if resolved.samefile(previous):
                    raise CollectionError(
                        "Duplicate evidence file detected."
                    )

        except (OSError, RuntimeError, ValueError):
            raise CollectionError(
                "Unable to validate evidence file."
            ) from None

        validated_paths.append(resolved)

    return tuple(validated_paths)
