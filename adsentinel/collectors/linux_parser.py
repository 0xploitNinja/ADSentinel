from pathlib import Path

from pydantic import ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.strict_json import decode_strict_json
from adsentinel.core.configuration import DomainConfiguration

MAX_FILE_SIZE = 5 * 1024 * 1024


def read_linux_evidence(source: Path) -> bytes:
    """Read supplied Linux configuration evidence."""

    if source.suffix.lower() != ".json":
        raise CollectionError(
            "Only JSON evidence files are supported."
        )

    try:
        if not source.is_file():
            raise CollectionError(
                "Evidence file does not exist."
            )

        with source.open("rb") as file:
            content = file.read(MAX_FILE_SIZE + 1)

    except OSError:
        raise CollectionError(
            "Unable to read Linux evidence."
        ) from None

    if len(content) > MAX_FILE_SIZE:
        raise CollectionError(
            "Evidence exceeds the 5 MB size limit."
        )

    return content


def parse_linux_evidence(
    content: bytes,
) -> DomainConfiguration:
    """Validate supplied normalized configuration evidence."""

    if len(content) > MAX_FILE_SIZE:
        raise CollectionError(
            "Evidence exceeds the 5 MB size limit."
        )

    try:
        return DomainConfiguration.model_validate(decode_strict_json(content))

    except (ValidationError, ValueError, UnicodeError, RecursionError):
        raise CollectionError(
            "Invalid Linux configuration evidence."
        ) from None
