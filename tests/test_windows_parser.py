from pathlib import Path

import pytest

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.windows_parser import (
    MAX_FILE_SIZE,
    decode_policy,
    parse_security_policy,
    read_security_policy,
)

FIXTURE = Path("tests/fixtures/windows_security_policy.inf")

VALID_POLICY = (
    "[System Access]\n"
    "MinimumPasswordLength = 14\n"
    "PasswordComplexity = 1\n"
)


@pytest.mark.parametrize(
    "encoding",
    ["utf-8", "utf-8-sig", "utf-16"],
)
def test_supported_encodings(encoding):
    assert decode_policy(
        VALID_POLICY.encode(encoding)
    ) == VALID_POLICY


def test_invalid_encoding():
    with pytest.raises(CollectionError):
        decode_policy(b"\xff\xff\xff")


def test_parse_valid_fixture():
    settings = parse_security_policy(
        FIXTURE.read_bytes()
    )

    assert len(settings) == 9
    assert settings["MinimumPasswordLength"] == 14
    assert settings["PasswordHistorySize"] == 24
    assert settings["PasswordComplexity"] == 1
    assert settings["ClearTextPassword"] == 0
    assert settings["LockoutBadCount"] == 10
    assert settings["LockoutDuration"] == 15
    assert settings["ResetLockoutCount"] == 15
    assert settings["MinimumPasswordAge"] == 1
    assert settings["MaximumPasswordAge"] == 90


def test_parse_utf16_policy():
    settings = parse_security_policy(
        VALID_POLICY.encode("utf-16")
    )

    assert settings["MinimumPasswordLength"] == 14


def test_missing_settings_preserved():
    settings = parse_security_policy(
        b"[System Access]\nMinimumPasswordLength = 14\n"
    )

    assert settings == {
        "MinimumPasswordLength": 14
    }


def test_unknown_settings_ignored():
    settings = parse_security_policy(
        b"[System Access]\n"
        b"MinimumPasswordLength = 14\n"
        b"UnknownSetting = 123\n"
    )

    assert settings == {
        "MinimumPasswordLength": 14
    }


def test_empty_system_access_section():
    assert parse_security_policy(
        b"[System Access]\n"
    ) == {}


def test_missing_system_access_section():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"[Version]\nRevision = 1\n"
        )


def test_duplicate_setting():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"[System Access]\n"
            b"MinimumPasswordLength = 14\n"
            b"MinimumPasswordLength = 8\n"
        )


def test_duplicate_section():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"[System Access]\n"
            b"[System Access]\n"
        )


@pytest.mark.parametrize(
    "value",
    ["invalid", "14.5", "true", ""],
)
def test_invalid_integer(value):
    content = (
        "[System Access]\n"
        f"MinimumPasswordLength = {value}\n"
    ).encode()

    with pytest.raises(CollectionError):
        parse_security_policy(content)


def test_malformed_policy():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"MinimumPasswordLength = 14\n"
        )


def test_default_values_rejected():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"[DEFAULT]\n"
            b"MinimumPasswordLength = 14\n"
            b"[System Access]\n"
        )


def test_oversized_policy_content():
    with pytest.raises(CollectionError):
        parse_security_policy(
            b"x" * (MAX_FILE_SIZE + 1)
        )


def test_read_valid_policy():
    assert read_security_policy(FIXTURE) == FIXTURE.read_bytes()


def test_unsupported_extension(tmp_path):
    source = tmp_path / "policy.txt"
    source.write_text(VALID_POLICY)

    with pytest.raises(CollectionError):
        read_security_policy(source)


def test_missing_file(tmp_path):
    with pytest.raises(CollectionError):
        read_security_policy(
            tmp_path / "missing.inf"
        )


def test_directory_rejected(tmp_path):
    source = tmp_path / "directory.inf"
    source.mkdir()

    with pytest.raises(CollectionError):
        read_security_policy(source)


def test_oversized_policy_file(tmp_path):
    source = tmp_path / "oversized.inf"
    source.write_bytes(
        b"x" * (MAX_FILE_SIZE + 1)
    )

    with pytest.raises(CollectionError):
        read_security_policy(source)


def test_uppercase_extension(tmp_path):
    source = tmp_path / "policy.INF"
    source.write_bytes(VALID_POLICY.encode())

    assert read_security_policy(source) == VALID_POLICY.encode()
