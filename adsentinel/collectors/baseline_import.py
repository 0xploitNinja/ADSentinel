from pathlib import Path

from pydantic import ValidationError

from adsentinel.collectors.strict_json import decode_strict_json
from adsentinel.core.baseline import (
    PasswordPolicyBaseline,
    SecurityBaseline,
)

MAX_BASELINE_SIZE = 64 * 1024


class BaselineImportError(Exception):
    """Raised when baseline import fails."""


def load_baseline(
    file_path: str | Path,
) -> SecurityBaseline:

    path = Path(file_path)

    if path.suffix.lower() != ".json":
        raise BaselineImportError(
            "Only JSON baseline files are supported."
        )

    try:
        if not path.is_file():
            raise BaselineImportError(
                "Baseline file does not exist."
            )

        with path.open("rb") as file:
            content = file.read(MAX_BASELINE_SIZE + 1)

    except OSError:
        raise BaselineImportError(
            "Unable to read baseline file."
        ) from None

    if len(content) > MAX_BASELINE_SIZE:
        raise BaselineImportError(
            "Baseline exceeds the 64 KB size limit."
        )

    try:
        data = decode_strict_json(content)

        if isinstance(data, dict):
            legacy_fields = PasswordPolicyBaseline.model_fields

            if data and set(data).issubset(legacy_fields):
                data = {"password_policy": data}

        return SecurityBaseline.model_validate(data)

    except (ValidationError, ValueError, UnicodeError, RecursionError):
        raise BaselineImportError(
            "Invalid security baseline."
        ) from None
