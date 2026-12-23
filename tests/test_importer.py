from pathlib import Path

import pytest

from adsentinel.collectors.file_import import (
    ConfigurationImportError,
    load_configuration,
)

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "domain_configuration.json"
)


def test_valid_configuration():
    config = load_configuration(FIXTURE)

    assert config.domain == "lab.example.com"
    assert config.password_policy is not None
    assert config.password_policy.minimum_password_length == 14


def test_missing_file(tmp_path):
    with pytest.raises(ConfigurationImportError):
        load_configuration(tmp_path / "missing.json")


def test_unsupported_format(tmp_path):
    file = tmp_path / "config.txt"
    file.write_text("example")

    with pytest.raises(ConfigurationImportError):
        load_configuration(file)


def test_invalid_json(tmp_path):
    file = tmp_path / "invalid.json"
    file.write_text("invalid JSON")

    with pytest.raises(ConfigurationImportError):
        load_configuration(file)


def test_invalid_schema(tmp_path):
    file = tmp_path / "config.json"
    file.write_text('{"domain": 123}')

    with pytest.raises(ConfigurationImportError):
        load_configuration(file)


def test_missing_policy(tmp_path):
    file = tmp_path / "config.json"
    file.write_text('{"domain": "lab.example.com"}')

    config = load_configuration(file)

    assert config.password_policy is None
    assert "password_policy" not in config.assessment_data()


def test_oversized_file(tmp_path):
    file = tmp_path / "large.json"
    file.write_bytes(b"x" * (5 * 1024 * 1024 + 1))

    with pytest.raises(ConfigurationImportError):
        load_configuration(file)
