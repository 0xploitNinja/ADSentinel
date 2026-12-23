from pathlib import Path

import pytest

from adsentinel.collectors.access import AccessPolicy
from adsentinel.collectors.access_guard import (
    validate_collection_access,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration import (
    AssessmentScope,
    CollectionConfiguration,
    CollectionMode,
    EvidenceInput,
)
from adsentinel.collectors.models import EvidenceSource

AUTHORIZATION = "LAB-AUTH-001"
DOMAIN = "lab.example.com"


def build_configuration(*sources):
    return CollectionConfiguration(
        scope=AssessmentScope(
            domain=DOMAIN,
            authorization_reference=AUTHORIZATION,
        ),
        access_policy=AccessPolicy(
            authorization_reference=AUTHORIZATION,
        ),
        sources=tuple(sources),
    )


def make_source(path, source=EvidenceSource.LINUX_EXPORT):
    return EvidenceInput(
        source=source,
        path=path,
    )


@pytest.fixture
def evidence_file(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text(
        '{"domain": "lab.example.com"}',
        encoding="utf-8",
    )
    return path


def test_valid_linux_evidence(evidence_file):
    config = build_configuration(
        make_source(evidence_file),
    )

    assert validate_collection_access(config) == (
        evidence_file.resolve(),
    )


def test_valid_windows_evidence():
    path = Path(
        "tests/fixtures/windows_security_policy.inf"
    )

    config = build_configuration(
        make_source(
            path,
            EvidenceSource.WINDOWS_EXPORT,
        ),
    )

    assert validate_collection_access(config) == (
        path.resolve(),
    )


def test_valid_offline_json(evidence_file):
    config = build_configuration(
        make_source(
            evidence_file,
            EvidenceSource.OFFLINE_JSON,
        ),
    )

    assert validate_collection_access(config) == (
        evidence_file.resolve(),
    )


def test_multiple_evidence_sources(evidence_file, tmp_path):
    second = tmp_path / "second.inf"
    second.write_text("[System Access]", encoding="utf-8")

    config = build_configuration(
        make_source(evidence_file),
        make_source(
            second,
            EvidenceSource.WINDOWS_EXPORT,
        ),
    )

    paths = validate_collection_access(config)

    assert paths == (
        evidence_file.resolve(),
        second.resolve(),
    )


def test_missing_evidence(tmp_path):
    config = build_configuration(
        make_source(tmp_path / "missing.json"),
    )

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_directory_rejected(tmp_path):
    path = tmp_path / "directory.json"
    path.mkdir()

    config = build_configuration(make_source(path))

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_unsupported_source(evidence_file):
    config = build_configuration(
        make_source(
            evidence_file,
            EvidenceSource.MANUAL_ATTESTATION,
        ),
    )

    with pytest.raises(
        CollectionError,
        match="Unsupported evidence source",
    ):
        validate_collection_access(config)


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        ("evidence.txt", EvidenceSource.LINUX_EXPORT),
        ("evidence.json", EvidenceSource.WINDOWS_EXPORT),
        ("evidence.inf", EvidenceSource.OFFLINE_JSON),
    ],
)
def test_extension_mismatch(tmp_path, filename, source):
    path = tmp_path / filename
    path.write_text("synthetic", encoding="utf-8")

    config = build_configuration(
        make_source(path, source),
    )

    with pytest.raises(
        CollectionError,
        match="Evidence file extension does not match",
    ):
        validate_collection_access(config)


def test_uppercase_extension(tmp_path):
    path = tmp_path / "evidence.JSON"
    path.write_text("{}", encoding="utf-8")

    config = build_configuration(make_source(path))

    assert validate_collection_access(config) == (
        path.resolve(),
    )


def create_symlink(link, target):
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links unavailable.")


def test_duplicate_symlink(evidence_file, tmp_path):
    alias = tmp_path / "alias.json"
    create_symlink(alias, evidence_file)

    config = build_configuration(
        make_source(evidence_file),
        make_source(alias),
    )

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_duplicate_hardlink(evidence_file, tmp_path):
    alias = tmp_path / "hardlink.json"

    try:
        alias.hardlink_to(evidence_file)
    except (OSError, NotImplementedError):
        pytest.skip("Hard links unavailable.")

    config = build_configuration(
        make_source(evidence_file),
        make_source(alias),
    )

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_resolved_extension_mismatch(tmp_path):
    target = tmp_path / "evidence.txt"
    target.write_text("{}", encoding="utf-8")

    alias = tmp_path / "evidence.json"
    create_symlink(alias, target)

    config = build_configuration(make_source(alias))

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_broken_symlink(tmp_path):
    alias = tmp_path / "broken.json"
    create_symlink(alias, tmp_path / "missing.json")

    config = build_configuration(make_source(alias))

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_duplicate_relative_path(evidence_file, monkeypatch):
    monkeypatch.chdir(evidence_file.parent)

    config = build_configuration(
        make_source(evidence_file.resolve()),
        make_source(Path(evidence_file.name)),
    )

    with pytest.raises(CollectionError):
        validate_collection_access(config)


def test_resolution_error(evidence_file, monkeypatch):
    config = build_configuration(
        make_source(evidence_file),
    )

    def raise_error(*args, **kwargs):
        raise PermissionError("Synthetic permission error")

    monkeypatch.setattr(Path, "resolve", raise_error)

    with pytest.raises(
        CollectionError,
        match="Unable to validate evidence file",
    ):
        validate_collection_access(config)


def test_defensive_access_policy_validation(
    evidence_file,
    monkeypatch,
):
    config = build_configuration(
        make_source(evidence_file),
    )

    def reject_policy(self):
        raise ValueError("Synthetic invalid policy")

    monkeypatch.setattr(
        AccessPolicy,
        "validate_security_requirements",
        reject_policy,
    )

    with pytest.raises(
        CollectionError,
        match="Collection access policy validation failed",
    ):
        validate_collection_access(config)


def test_defensive_collection_mode_validation(evidence_file):
    config = build_configuration(
        make_source(evidence_file),
    )

    invalid = config.model_copy(
        update={"mode": CollectionMode.HYBRID},
    )

    with pytest.raises(
        CollectionError,
        match="Unsupported collection mode",
    ):
        validate_collection_access(invalid)


def test_defensive_authorization_validation(evidence_file):
    config = build_configuration(
        make_source(evidence_file),
    )

    invalid = config.model_copy(
        update={
            "access_policy": AccessPolicy(
                authorization_reference="DIFFERENT-AUTH-001",
            ),
        },
    )

    with pytest.raises(
        CollectionError,
        match="Assessment authorization references do not match",
    ):
        validate_collection_access(invalid)


def test_evidence_remains_unchanged(evidence_file):
    original = evidence_file.read_bytes()

    config = build_configuration(
        make_source(evidence_file),
    )

    validate_collection_access(config)

    assert evidence_file.read_bytes() == original
