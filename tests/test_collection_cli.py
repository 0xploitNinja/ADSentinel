import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.models import CollectionResult

runner = CliRunner()

DOMAIN = "lab.example.com"

FIXTURES = Path(__file__).parent / "fixtures"

WINDOWS_FIXTURE = FIXTURES / "windows_security_policy.inf"
LINUX_FIXTURE = FIXTURES / "domain_configuration.json"


def collect_arguments(source, input_path, output):
    return [
        "collect",
        "--source", source,
        "--input", str(input_path),
        "--domain", DOMAIN,
        "--authorization", "LAB-TEST-001",
        "--output", str(output),
    ]


def create_manifest(tmp_path, minimum_length=14):
    evidence = tmp_path / "evidence.json"

    evidence.write_text(
        json.dumps({
            "schema_version": "1.0",
            "domain": DOMAIN,
            "password_policy": {
                "minimum_password_length": minimum_length,
            },
        }),
        encoding="utf-8",
    )

    manifest = tmp_path / "manifest.json"

    manifest.write_text(
        json.dumps({
            "configuration": {
                "scope": {
                    "domain": DOMAIN,
                    "authorization_reference": "LAB-TEST-001",
                },
                "access_policy": {
                    "authorization_reference": "LAB-TEST-001",
                },
                "sources": [
                    {
                        "source": "linux_export",
                        "path": str(evidence),
                        "platform": "linux",
                    },
                ],
            },
            "evidence_scopes": [
                {
                    "scope_type": "domain",
                    "domain": DOMAIN,
                },
            ],
        }),
        encoding="utf-8",
    )

    return manifest


def test_collect_command_available():
    result = runner.invoke(app, ["collect", "--help"])

    assert result.exit_code == 0
    assert "--authorization" in result.output


def test_assess_command_available():
    result = runner.invoke(app, ["assess", "--help"])

    assert result.exit_code == 0
    assert "--require-complete" in result.output


@pytest.mark.parametrize(
    ("source", "fixture", "collector_id"),
    [
        ("windows", WINDOWS_FIXTURE, "ADS-COL-WIN"),
        ("linux", LINUX_FIXTURE, "ADS-COL-LNX"),
    ],
)
def test_collect_supported_sources(
    tmp_path,
    source,
    fixture,
    collector_id,
):
    output = tmp_path / "collection.json"

    result = runner.invoke(
        app,
        collect_arguments(source, fixture, output),
    )

    assert result.exit_code == 0, result.output
    assert output.is_file()

    collection = CollectionResult.model_validate_json(
        output.read_bytes()
    )

    assert collection.collector_id == collector_id
    assert collection.configuration.domain == DOMAIN
    assert len(collection.evidence) == 1
    assert collection.evidence[0].sha256 is not None


def test_collect_unsupported_source(tmp_path):
    output = tmp_path / "collection.json"

    result = runner.invoke(
        app,
        collect_arguments(
            "unsupported",
            LINUX_FIXTURE,
            output,
        ),
    )

    assert result.exit_code == 2
    assert not output.exists()


def test_collect_missing_evidence(tmp_path):
    output = tmp_path / "collection.json"

    result = runner.invoke(
        app,
        collect_arguments(
            "linux",
            tmp_path / "missing.json",
            output,
        ),
    )

    assert result.exit_code == 2
    assert not output.exists()


def test_collect_invalid_output_extension(tmp_path):
    output = tmp_path / "collection.txt"

    result = runner.invoke(
        app,
        collect_arguments(
            "linux",
            LINUX_FIXTURE,
            output,
        ),
    )

    assert result.exit_code == 2
    assert not output.exists()


def test_collect_preserves_existing_output(tmp_path):
    output = tmp_path / "collection.json"
    output.write_text("original content", encoding="utf-8")

    result = runner.invoke(
        app,
        collect_arguments(
            "linux",
            LINUX_FIXTURE,
            output,
        ),
    )

    assert result.exit_code == 2
    assert output.read_text(
        encoding="utf-8"
    ) == "original content"


def test_collect_requires_authorization(tmp_path):
    result = runner.invoke(
        app,
        [
            "collect",
            "--source", "linux",
            "--input", str(LINUX_FIXTURE),
            "--domain", DOMAIN,
            "--output", str(tmp_path / "collection.json"),
        ],
    )

    assert result.exit_code == 2


def test_collect_rejects_blank_authorization(tmp_path):
    output = tmp_path / "collection.json"

    arguments = collect_arguments(
        "linux",
        LINUX_FIXTURE,
        output,
    )

    arguments[
        arguments.index("--authorization") + 1
    ] = "   "

    result = runner.invoke(app, arguments)

    assert result.exit_code == 2
    assert not output.exists()


def test_assess_success(tmp_path):
    manifest = create_manifest(tmp_path)

    result = runner.invoke(
        app,
        ["assess", "--config", str(manifest)],
    )

    assert result.exit_code == 0
    assert "Aggregated Assessment Summary" in result.output
    assert "Incomplete" in result.output


def test_assess_requires_complete(tmp_path):
    manifest = create_manifest(tmp_path)

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--require-complete",
        ],
    )

    assert result.exit_code == 3


def test_assess_no_failed_controls(tmp_path):
    manifest = create_manifest(tmp_path)

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 0


def test_assess_failed_control_gating(tmp_path):
    manifest = create_manifest(
        tmp_path,
        minimum_length=8,
    )

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 1


def test_assess_exit_code_precedence(tmp_path):
    manifest = create_manifest(
        tmp_path,
        minimum_length=8,
    )

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--fail-on-findings",
            "--require-complete",
        ],
    )

    assert result.exit_code == 3


def test_assess_missing_manifest(tmp_path):
    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(tmp_path / "missing.json"),
        ],
    )

    assert result.exit_code == 2


def test_assess_invalid_manifest(tmp_path):
    manifest = tmp_path / "invalid.json"
    manifest.write_text("invalid JSON", encoding="utf-8")

    result = runner.invoke(
        app,
        ["assess", "--config", str(manifest)],
    )

    assert result.exit_code == 2


def test_assess_invalid_baseline(tmp_path):
    manifest = create_manifest(tmp_path)

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--baseline", str(tmp_path / "missing.json"),
        ],
    )

    assert result.exit_code == 2


def test_assess_custom_baseline(tmp_path):
    manifest = create_manifest(tmp_path)

    baseline = tmp_path / "baseline.json"

    baseline.write_text(
        json.dumps({
            "password_policy": {
                "minimum_password_length": 16,
            },
        }),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "assess",
            "--config", str(manifest),
            "--baseline", str(baseline),
            "--fail-on-findings",
        ],
    )

    assert result.exit_code == 1
