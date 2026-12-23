from configparser import ConfigParser, Error
from pathlib import Path

from adsentinel.collectors.base import CollectionError

MAX_FILE_SIZE = 5 * 1024 * 1024

SUPPORTED_FIELDS = frozenset({
    "MinimumPasswordLength",
    "PasswordHistorySize",
    "PasswordComplexity",
    "ClearTextPassword",
    "LockoutBadCount",
    "LockoutDuration",
    "ResetLockoutCount",
    "MinimumPasswordAge",
    "MaximumPasswordAge",
})


def decode_policy(content: bytes) -> str:
    """Decode supported Windows policy file encodings."""

    try:
        if content.startswith((b"\xff\xfe", b"\xfe\xff")):
            return content.decode("utf-16")

        return content.decode("utf-8-sig")

    except UnicodeError:
        raise CollectionError(
            "Unsupported policy file encoding."
        ) from None


def parse_security_policy(
    content: bytes,
) -> dict[str, int]:
    """Parse supported settings from supplied policy evidence."""

    if len(content) > MAX_FILE_SIZE:
        raise CollectionError(
            "Policy file exceeds the 5 MB size limit."
        )

    parser = ConfigParser(
        interpolation=None,
        strict=True,
    )

    parser.optionxform = str

    try:
        parser.read_string(decode_policy(content))

    except Error:
        raise CollectionError(
            "Invalid Windows security policy format."
        ) from None

    if not parser.has_section("System Access"):
        raise CollectionError(
            "System Access section is missing."
        )

    if parser.defaults():
        raise CollectionError(
            "Unexpected default policy values."
        )

    settings: dict[str, int] = {}

    for field in SUPPORTED_FIELDS:
        if not parser.has_option("System Access", field):
            continue

        value = parser.get("System Access", field)

        try:
            settings[field] = int(value)

        except ValueError:
            raise CollectionError(
                f"Invalid integer value for {field}."
            ) from None

    return settings


def read_security_policy(source: Path) -> bytes:
    """Read a bounded Windows security policy file."""

    if source.suffix.lower() != ".inf":
        raise CollectionError(
            "Only INF policy files are supported."
        )

    try:
        if not source.is_file():
            raise CollectionError(
                "Policy file does not exist."
            )

        with source.open("rb") as file:
            content = file.read(MAX_FILE_SIZE + 1)

    except OSError:
        raise CollectionError(
            "Unable to read policy file."
        ) from None

    if len(content) > MAX_FILE_SIZE:
        raise CollectionError(
            "Policy file exceeds the 5 MB size limit."
        )

    return content
