"""Local CSV/JSON evidence preparation and aggregate readiness checks."""
import csv
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.evidence_workbook import (
    HEADER,
    MAX_CSV_BYTES,
    EvidenceWorkbookError,
    blank_configuration,
    convert_workbook,
    export_template,
    import_workbook,
    summarize_evidence,
)
from adsentinel.collectors.field_inventory import get_configuration_inventory
from adsentinel.collectors.file_import import ConfigurationImportError, load_configuration
from adsentinel.core.registry import build_engine

DOMAIN = "lab.example.com"
FIXTURE = Path(__file__).parent / "fixtures/expanded_assurance_configuration.json"
runner = CliRunner()


def workbook(tmp_path, rows):
    path = tmp_path / "input.csv"
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(HEADER)
        writer.writerows(rows)
    return path


@pytest.mark.parametrize("suffix", [".json", ".csv"])
def test_blank_template(tmp_path, suffix):
    output = tmp_path / f"blank{suffix}"
    assert export_template(output, DOMAIN) == output
    if suffix == ".json":
        configuration = load_configuration(output)
    else:
        configuration = import_workbook(output, DOMAIN)
        with output.open(newline="") as handle:
            fields = list(csv.DictReader(handle))
        assert [row["field_path"] for row in fields] == list(get_configuration_inventory())
        assert all(not row["value"] and not row["evidence_reference"] for row in fields)
    summary = summarize_evidence(configuration)
    assert summary["total_fields"] == summary["missing_fields"] == 149
    assert summary["supplied_fields"] == 0
    assert summary["total_controls"] == 150
    assert summary["status_counts"]["Not Assessed"] == 149
    assert not summary["is_complete"]
    assert not summary["manual_evidence_independently_verified"]
    if __import__("os").name == "posix":
        assert output.stat().st_mode & 0o077 == 0


def test_blank_configuration():
    template = blank_configuration(DOMAIN)
    assert len(template.assessment_data()) > 2
    assert summarize_evidence(template)["supplied_fields"] == 0


def test_complete_import_roundtrip(tmp_path):
    config = load_configuration(FIXTURE)
    data = config.assessment_data()
    rows = []
    for field_path in get_configuration_inventory():
        section, field = field_path.split(".")
        values = data[section]
        value = values[field]
        rows.append((field_path, str(value).lower(), values.get("evidence_references", {}).get(field, "")))
    source = workbook(tmp_path, rows)
    out = tmp_path / "complete.json"
    convert_workbook(source, out, DOMAIN)
    restored = load_configuration(out)
    assert restored == config
    summary = summarize_evidence(restored)
    assert summary["supplied_fields"] == 149
    assert summary["status_counts"] == {
        "Pass": 149, "Fail": 0, "Not Assessed": 0, "Not Applicable": 1, "Error": 0,
    }
    assert summary["is_complete"]
    assert DOMAIN not in json.dumps(summary)
    assert "SYNTHETIC" not in json.dumps(summary)


def test_false_attestation_is_not_pass(tmp_path):
    source = workbook(tmp_path, [
        ("dns_governance.dns_asset_inventory_maintained", "false", "LOCAL-EVIDENCE"),
    ])
    config = import_workbook(source, DOMAIN)
    result = build_engine().run(DOMAIN, config.assessment_data())
    finding = next(f for f in result.findings if f.finding_id == "ADS-DNS-001")
    assert finding.status.value == "Fail"
    assert finding.evidence_reference == "LOCAL-EVIDENCE"


def test_attestation_without_reference_is_not_assessed(tmp_path):
    config = import_workbook(workbook(tmp_path, [
        ("dns_governance.dns_asset_inventory_maintained", "true", ""),
    ]), DOMAIN)
    summary = summarize_evidence(config)
    assert summary["supplied_fields"] == 1
    assert summary["status_counts"]["Not Assessed"] == 149


@pytest.mark.parametrize("rows", [
    [("unknown.field", "true", "")],
    [("password_policy.minimum_password_length", "1", ""), ("password_policy.minimum_password_length", "2", "")],
    [("password_policy.minimum_password_length", "-1", "")],
    [("password_policy.minimum_password_length", "1e2", "")],
    [("password_policy.minimum_password_length", "1" * 20, "")],
    [("password_policy.complexity_enabled", "1", "")],
    [("password_policy.complexity_enabled", "true", "unexpected")],
    [("dns_governance.dns_asset_inventory_maintained", "", "orphan")],
    [("dns_governance.dns_asset_inventory_maintained", "true", "x" * 1001)],
    [("dns_governance.dns_asset_inventory_maintained", "true", "x\ny")],
    [("password_policy.minimum_password_length", "14")],
    [("password_policy.minimum_password_length", "14", "", "extra")],
])
def test_invalid_rows_rejected(tmp_path, rows):
    with pytest.raises(EvidenceWorkbookError):
        import_workbook(workbook(tmp_path, rows), DOMAIN)


@pytest.mark.parametrize("content", [
    b"invalid,header\n",
    b'field_path,value,evidence_reference\n"unclosed',
    b"\xff",
    b"x" * (MAX_CSV_BYTES + 1),
])
def test_invalid_csv_rejected(tmp_path, content):
    source = tmp_path / "input.csv"
    source.write_bytes(content)
    with pytest.raises(EvidenceWorkbookError):
        import_workbook(source, DOMAIN)


def test_missing_or_invalid_extension(tmp_path):
    for path in (tmp_path / "missing.csv", tmp_path / "bad.txt"):
        with pytest.raises(EvidenceWorkbookError):
            import_workbook(path, DOMAIN)
    with pytest.raises(EvidenceWorkbookError):
        export_template(tmp_path / "bad.txt", DOMAIN)
    with pytest.raises(EvidenceWorkbookError):
        export_template(tmp_path / "blank.csv", "")


def test_output_no_overwrite(tmp_path):
    output = tmp_path / "existing.json"
    output.write_text("keep")
    with pytest.raises(EvidenceWorkbookError):
        export_template(output, DOMAIN)
    with pytest.raises(EvidenceWorkbookError):
        convert_workbook(workbook(tmp_path, []), output, DOMAIN)
    assert output.read_text() == "keep"


def test_output_symlink_rejected(tmp_path):
    existing = tmp_path / "existing"
    existing.write_text("keep")
    link = tmp_path / "link.json"
    link.symlink_to(existing)
    with pytest.raises(EvidenceWorkbookError):
        export_template(link, DOMAIN)
    assert existing.read_text() == "keep"


@pytest.mark.parametrize("body", [
    '{"domain":"lab.example.com","domain":"other.example.com"}',
    '{"domain":"lab.example.com","password_policy":{"minimum_password_length":14,"minimum_password_length":1}}',
    '{"domain":"lab.example.com","password_policy":{"minimum_password_length":NaN}}',
    '{"domain":"lab.example.com","password_policy":{"minimum_password_length":Infinity}}',
])
def test_ambiguous_json_rejected(tmp_path, body):
    source = tmp_path / "configuration.json"
    source.write_text(body)
    with pytest.raises(ConfigurationImportError):
        load_configuration(source)


def test_commands_and_strict_preflight(tmp_path):
    template = tmp_path / "empty.csv"
    result = runner.invoke(app, ["evidence", "template", "--domain", DOMAIN, "-o", str(template)])
    assert result.exit_code == 0
    output = tmp_path / "empty.json"
    result = runner.invoke(app, [
        "evidence", "import-csv", "--domain", DOMAIN, "-i", str(template), "-o", str(output),
    ])
    assert result.exit_code == 0
    result = runner.invoke(app, ["evidence", "validate", "-c", str(output)])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["supplied_fields"] == 0
    result = runner.invoke(app, ["evidence", "validate", "-c", str(output), "--require-complete"])
    assert result.exit_code == 3
    result = runner.invoke(app, ["evidence", "validate", "-c", str(FIXTURE), "--require-complete"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["is_complete"]


@pytest.mark.parametrize("arguments", [
    ["template", "--domain", DOMAIN, "-o", "bad.txt"],
    ["import-csv", "--domain", DOMAIN, "-i", "missing.csv", "-o", "out.json"],
    ["validate", "-c", "missing.json"],
])
def test_cli_import_errors(arguments):
    result = runner.invoke(app, ["evidence", *arguments])
    assert result.exit_code == 2


def test_preflight_baseline(tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"dns_governance":{"dns_asset_inventory_maintained":false}}')
    result = runner.invoke(app, ["evidence", "validate", "-c", str(FIXTURE), "-b", str(baseline)])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["status_counts"]["Not Applicable"] == 2


def test_linux_parser_rejects_duplicate_fields():
    from adsentinel.collectors.base import CollectionError
    from adsentinel.collectors.linux_parser import parse_linux_evidence

    with pytest.raises(CollectionError):
        parse_linux_evidence(b'{"domain":"lab.example.com","domain":"other.example.com"}')


def test_baseline_rejects_duplicate_fields(tmp_path):
    from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline

    path = tmp_path / "baseline.json"
    path.write_text('{"minimum_password_length":14,"minimum_password_length":1}')
    with pytest.raises(BaselineImportError):
        load_baseline(path)


def test_manifest_rejects_duplicate_fields(tmp_path):
    from adsentinel.collectors.base import CollectionError
    from adsentinel.collectors.manifest import load_collection_manifest

    path = tmp_path / "manifest.json"
    path.write_text('{"configuration":{},"configuration":{}}')
    with pytest.raises(CollectionError):
        load_collection_manifest(path)
