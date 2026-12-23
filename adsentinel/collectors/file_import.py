from pathlib import Path

from pydantic import ValidationError

from adsentinel.collectors.strict_json import decode_strict_json
from adsentinel.core.configuration import DomainConfiguration

MAX_FILE_SIZE = 5 * 1024 * 1024


class ConfigurationImportError(Exception):
    """Raised when configuration import fails."""


def load_configuration(
    file_path: str | Path,
) -> DomainConfiguration:

    path = Path(file_path)

    if path.suffix.lower() != ".json":
        raise ConfigurationImportError(
            "Only JSON configuration files are supported."
        )

    try:
        if not path.is_file():
            raise ConfigurationImportError(
                "Configuration file does not exist."
            )

        with path.open("rb") as file:
            content = file.read(MAX_FILE_SIZE + 1)

        if len(content) > MAX_FILE_SIZE:
            raise ConfigurationImportError(
                "Configuration exceeds the 5 MB size limit."
            )

    except OSError as exc:
        raise ConfigurationImportError(
            "Unable to read configuration file."
        ) from exc

    try:
        parsed = decode_strict_json(content)
        return DomainConfiguration.model_validate(parsed)

    except (ValidationError, ValueError, UnicodeError, RecursionError):
        raise ConfigurationImportError(
            "Invalid configuration format or schema."
        ) from None
