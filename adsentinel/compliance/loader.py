from importlib.resources import files
from pathlib import Path

from pydantic import ValidationError

from adsentinel.compliance.models import ComplianceCatalog

MAX_CATALOG_SIZE = 1024 * 1024


class ComplianceCatalogError(Exception):
    """Raised when a compliance catalog cannot be loaded."""


def parse_catalog(content: bytes) -> ComplianceCatalog:
    """Validate serialized compliance catalog data."""

    if len(content) > MAX_CATALOG_SIZE:
        raise ComplianceCatalogError(
            "Compliance catalog exceeds the 1 MB size limit."
        )

    try:
        return ComplianceCatalog.model_validate_json(content)

    except ValidationError:
        raise ComplianceCatalogError(
            "Invalid compliance catalog schema."
        ) from None


def load_default_catalog() -> ComplianceCatalog:
    """Load the bundled compliance mapping catalog."""

    try:
        resource = files("adsentinel.compliance").joinpath(
            "catalogs",
            "default.json",
        )

        with resource.open("rb") as file:
            content = file.read(MAX_CATALOG_SIZE + 1)

    except OSError:
        raise ComplianceCatalogError(
            "Unable to read the default compliance catalog."
        ) from None

    return parse_catalog(content)


def load_catalog(
    file_path: str | Path,
) -> ComplianceCatalog:
    """Load a locally supplied compliance mapping catalog."""

    path = Path(file_path)

    if path.suffix.lower() != ".json":
        raise ComplianceCatalogError(
            "Only JSON compliance catalogs are supported."
        )

    try:
        with path.open("rb") as file:
            content = file.read(MAX_CATALOG_SIZE + 1)

    except OSError:
        raise ComplianceCatalogError(
            "Unable to read compliance catalog."
        ) from None

    return parse_catalog(content)
