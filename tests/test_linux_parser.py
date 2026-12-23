from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.linux_parser import (
    MAX_FILE_SIZE,
    parse_linux_evidence,
    read_linux_evidence,
)
from adsentinel.core.configuration import DomainConfiguration

FIXTURE = Path("tests/fixtures/domain_configuration.json")

VALID_EVIDENCE = b'{"domain": "lab.example.com"}'


def test_parse_valid_evidence():
    config = parse_linux_evidence(
        FIXTURE.read_bytes()
    )

    assert isinstance(config, DomainConfiguration)
    assert config.domain == "lab.example.com"
    assert config.password_policy.minimum_password_length == 14


def test_minimal_configuration():
    config = parse_linux_evidence(VALID_EVIDENCE)

    assert config.domain == "lab.example.com"
    assert config.password_policy is None
    assert config.authentication is None


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"invalid JSON",
        b'{"domain":',
        b"[]",
        b"null",
        b"\xff\xff",
    ],
)
def test_malformed_json(content):
    with pytest.raises(CollectionError):
        parse_linux_evidence(content)


@pytest.mark.parametrize(
    "content",
    [
        b"{}",
        b'{"domain": ""}',
        b'{"domain": 123}',
        b'{"domain": "lab.example.com", "unknown": true}',
        b'{"domain": "lab.example.com", "schema_version": "2.0"}',
    ],
)
def test_invalid_schema(content):
    with pytest.raises(CollectionError):
        parse_linux_evidence(content)


def test_invalid_policy_value():
    content = (
        b'{"domain": "lab.example.com",'
        b'"password_policy":'
        b'{"minimum_password_length": -1}}'
    )

    with pytest.raises(CollectionError):
        parse_linux_evidence(content)


def test_strict_type_validation():
    content = (
        b'{"domain": "lab.example.com",'
        b'"password_policy":'
        b'{"minimum_password_length": "14"}}'
    )

    with pytest.raises(CollectionError):
        parse_linux_evidence(content)


def test_missing_policy_fields_preserved():
    content = (
        b'{"domain": "lab.example.com",'
        b'"password_policy":'
        b'{"minimum_password_length": 14}}'
    )

    config = parse_linux_evidence(content)

    assert config.password_policy.minimum_password_length == 14
    assert config.password_policy.complexity_enabled is None
    assert config.password_policy.password_history_count is None


def test_oversized_evidence_content():
    with pytest.raises(CollectionError):
        parse_linux_evidence(
            b"x" * (MAX_FILE_SIZE + 1)
        )


def test_read_valid_evidence():
    assert read_linux_evidence(FIXTURE) == FIXTURE.read_bytes()


def test_unsupported_extension(tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_bytes(VALID_EVIDENCE)

    with pytest.raises(CollectionError):
        read_linux_evidence(source)


def test_missing_file(tmp_path):
    with pytest.raises(CollectionError):
        read_linux_evidence(
            tmp_path / "missing.json"
        )


def test_directory_rejected(tmp_path):
    source = tmp_path / "directory.json"
    source.mkdir()

    with pytest.raises(CollectionError):
        read_linux_evidence(source)


def test_oversized_evidence_file(tmp_path):
    source = tmp_path / "oversized.json"

    source.write_bytes(
        b"x" * (MAX_FILE_SIZE + 1)
    )

    with pytest.raises(CollectionError):
        read_linux_evidence(source)


def test_uppercase_extension(tmp_path):
    source = tmp_path / "evidence.JSON"
    source.write_bytes(VALID_EVIDENCE)

    assert read_linux_evidence(source) == VALID_EVIDENCE


def test_file_read_error(tmp_path, monkeypatch):
    source = tmp_path / "evidence.json"
    source.write_bytes(VALID_EVIDENCE)

    def raise_read_error(*args, **kwargs):
        raise PermissionError("Access denied")

    monkeypatch.setattr(
        Path,
        "open",
        raise_read_error,
    )

    with pytest.raises(
        CollectionError,
        match="Unable to read Linux evidence",
    ):
        read_linux_evidence(source)
