"""Local evidence preparation. Never gathers evidence from a live directory."""
import csv
import io
import os
import re
from pathlib import Path

from pydantic import ValidationError

from adsentinel.collectors.field_inventory import get_configuration_inventory, unwrap_optional
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.configuration import DomainConfiguration
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine

MAX_CSV_BYTES = 1024 * 1024
HEADER = ("field_path", "value", "evidence_reference")
INTEGER = re.compile(r"[0-9]{1,18}")


class EvidenceWorkbookError(ValueError):
    """Invalid or unavailable local evidence workbook."""


def _schema_for(path: str) -> tuple[type, bool]:
    section, field = path.split(".", 1)
    model = unwrap_optional(DomainConfiguration.model_fields[section].annotation)
    return (
        unwrap_optional(model.model_fields[field].annotation),
        "evidence_references" in model.model_fields,
    )


def blank_configuration(domain: str) -> DomainConfiguration:
    """Return a schema-conformant empty template; no supplied evidence is inferred."""
    configuration: dict = {"domain": domain, "schema_version": "1.0"}
    for path in get_configuration_inventory():
        section, field = path.split(".", 1)
        values = configuration.setdefault(section, {})
        values[field] = None
        if _schema_for(path)[1]:
            values.setdefault("evidence_references", {})
    return DomainConfiguration.model_validate(configuration)


def _write_new(path: Path, content: str, suffix: str) -> Path:
    if path.suffix.lower() != suffix:
        raise EvidenceWorkbookError(f"Output must use the {suffix} extension.")
    try:
        # Exclusive creation refuses both existing files and symbolic links.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    except OSError as exc:
        raise EvidenceWorkbookError("Unable to create a new evidence file.") from exc
    return path


def export_template(path: Path, domain: str) -> Path:
    """Write an empty JSON template or an empty, fixed-inventory CSV workbook."""
    try:
        configuration = blank_configuration(domain)
    except ValidationError as exc:
        raise EvidenceWorkbookError("Invalid domain label.") from exc
    if path.suffix.lower() == ".json":
        return _write_new(path, configuration.model_dump_json(indent=2) + "\n", ".json")
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(HEADER)
    writer.writerows((field, "", "") for field in get_configuration_inventory())
    return _write_new(path, buffer.getvalue(), ".csv")


def _value(raw: str, field_type: type) -> bool | int | str | None:
    if raw == "":
        return None
    if field_type is bool:
        if raw.lower() == "true":
            return True
        if raw.lower() == "false":
            return False
        raise EvidenceWorkbookError("Boolean values must be true, false or empty.")
    if field_type is int:
        if not INTEGER.fullmatch(raw):
            raise EvidenceWorkbookError("Integer values must be non-negative decimal integers.")
        return int(raw)
    if field_type is str:
        return raw
    raise EvidenceWorkbookError("Unsupported workbook field type.")


def import_workbook(path: Path, domain: str) -> DomainConfiguration:
    """Reconstruct an existing configuration schema from explicit local CSV rows."""
    if path.suffix.lower() != ".csv":
        raise EvidenceWorkbookError("Only CSV evidence workbooks are supported.")
    try:
        # Reject nonregular paths rather than opening FIFOs or devices.
        if not path.is_file():
            raise EvidenceWorkbookError("Evidence workbook must be a regular file.")
        with path.open("rb") as handle:
            content = handle.read(MAX_CSV_BYTES + 1)
        if len(content) > MAX_CSV_BYTES:
            raise EvidenceWorkbookError("Evidence workbook exceeds the 1 MB limit.")
        reader = csv.reader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
        if tuple(next(reader, ())) != HEADER:
            raise EvidenceWorkbookError("Invalid workbook header.")
        configuration: dict = {"domain": domain}
        inventory = set(get_configuration_inventory())
        seen = set()
        for row in reader:
            if len(row) != 3:
                raise EvidenceWorkbookError("Every workbook row must contain three columns.")
            path_name, raw, reference = row
            if path_name not in inventory or path_name in seen:
                raise EvidenceWorkbookError("Unknown or duplicate workbook field.")
            seen.add(path_name)
            field_type, allows_reference = _schema_for(path_name)
            value = _value(raw.strip(), field_type)
            reference = reference.strip()
            if reference and (
                not allows_reference or value is None or len(reference) > 1000
                or any(ord(char) < 32 or ord(char) == 127 for char in reference)
            ):
                raise EvidenceWorkbookError("Invalid or unassociated evidence reference.")
            if value is None:
                continue
            section, field = path_name.split(".", 1)
            values = configuration.setdefault(section, {})
            values[field] = value
            if reference:
                values.setdefault("evidence_references", {})[field] = reference
        return DomainConfiguration.model_validate(configuration)
    except (OSError, UnicodeError, csv.Error, ValidationError) as exc:
        raise EvidenceWorkbookError("Unable to read or validate the evidence workbook.") from exc


def convert_workbook(source: Path, output: Path, domain: str) -> Path:
    configuration = import_workbook(source, domain)
    return _write_new(output, configuration.model_dump_json(exclude_none=True, indent=2) + "\n", ".json")


def summarize_evidence(
    configuration: DomainConfiguration, baseline: SecurityBaseline | None = None,
) -> dict:
    """Return aggregate readiness only, without domain, values or evidence IDs."""
    supplied = configuration.assessment_data()
    result = build_engine(baseline).run(configuration.domain, supplied)
    inventory = get_configuration_inventory()
    present = sum(
        supplied.get(section, {}).get(field) is not None
        for section, field in (path.split(".", 1) for path in inventory)
    )
    return {
        "configuration_schema_valid": True,
        "total_fields": len(inventory),
        "supplied_fields": present,
        "missing_fields": len(inventory) - present,
        "total_controls": result.total_checks,
        "status_counts": {
            status.value: sum(f.status == status for f in result.findings) for status in Status
        },
        "assessment_completeness": result.assessment_completeness,
        "is_complete": result.is_complete,
        "scope": "supplied_configuration_only",
        "manual_evidence_independently_verified": False,
    }
