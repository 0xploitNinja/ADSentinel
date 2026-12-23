from types import UnionType
from typing import Union, get_args, get_origin

from pydantic import BaseModel

from adsentinel.core.configuration import DomainConfiguration

EXCLUDED_FIELDS = frozenset({
    "domain",
    "schema_version",
    "evidence_references",
})

SUPPORTED_TYPES = frozenset({
    bool,
    int,
    str,
})


def unwrap_optional(annotation):
    """Extract the underlying type from an optional annotation."""

    if get_origin(annotation) in (UnionType, Union):
        arguments = tuple(
            argument
            for argument in get_args(annotation)
            if argument is not type(None)
        )

        if len(arguments) == 1:
            return arguments[0]

    return annotation


def discover_fields(
    model: type[BaseModel],
    prefix: str = "",
) -> tuple[str, ...]:
    """Discover supported scalar configuration fields."""

    fields: list[str] = []

    for name, definition in sorted(model.model_fields.items()):
        if name in EXCLUDED_FIELDS:
            continue

        field_path = f"{prefix}.{name}" if prefix else name

        annotation = unwrap_optional(
            definition.annotation
        )

        if (
            isinstance(annotation, type)
            and issubclass(annotation, BaseModel)
        ):
            fields.extend(
                discover_fields(
                    annotation,
                    prefix=field_path,
                )
            )

        elif annotation in SUPPORTED_TYPES:
            fields.append(field_path)

        else:
            raise TypeError(
                f"Unsupported configuration field type: {field_path}"
            )

    return tuple(fields)


def get_configuration_inventory() -> tuple[str, ...]:
    """Return the expected configuration observation fields."""

    return discover_fields(DomainConfiguration)
