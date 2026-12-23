"""Release-bundle integrity and safe local installer tests."""

import hashlib
import json
import os

import pytest

from scripts import install_release as release

APP = "dist/adsentinel-1.0.0-py3-none-any.whl"
SDIST = "dist/adsentinel-1.0.0.tar.gz"
PIP = "release/wheelhouse/pip-26.3-py3-none-any.whl"
DEV = "release/wheelhouse/dev-1.0-py3-none-any.whl"


@pytest.fixture
def bundle(tmp_path):
    files = {}
    for relative in (APP, SDIST, PIP, DEV):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(relative.encode())
        files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {
        "schema_version": 1, "version": "1.0.0", "artifacts": files,
        "targets": {
            key: {"bootstrap": PIP, "runtime": [APP, PIP], "development": [DEV]}
            for key in release.TARGETS
        },
    }
    index = tmp_path / release.INDEX
    index.write_text(json.dumps(manifest))
    return tmp_path, manifest


def _write(root, manifest):
    (root / release.INDEX).write_text(json.dumps(manifest))


def test_verified_manifest(bundle):
    root, manifest = bundle
    assert release.verify_release(root) == manifest


def test_hash_mismatch(bundle):
    root, _ = bundle
    (root / APP).write_bytes(b"corrupted")
    with pytest.raises(release.ReleaseError, match="Checksum mismatch"):
        release.verify_release(root)


def test_missing_artifact(bundle):
    root, _ = bundle
    (root / APP).unlink()
    with pytest.raises(release.ReleaseError, match="Missing release artifact"):
        release.verify_release(root)


def test_symlink_rejected(bundle):
    root, _ = bundle
    path = root / APP
    target = root / "other.whl"
    path.rename(target)
    path.symlink_to(target)
    with pytest.raises(release.ReleaseError, match="Symbolic links"):
        release.verify_release(root)


def test_parent_symlink_rejected(bundle):
    root, _ = bundle
    wheelhouse = root / "release/wheelhouse"
    target = root / "other"
    wheelhouse.rename(target)
    wheelhouse.symlink_to(target, target_is_directory=True)
    with pytest.raises(release.ReleaseError, match="Symbolic links"):
        release.verify_release(root)


@pytest.mark.parametrize("relative", [
    "../outside.whl", "/tmp/evil.whl", "release/wheelhouse/../evil.whl",
    "release/wheelhouse/nested/evil.whl", "release/wheelhouse/foo\\evil.whl",
])
def test_nonrelease_paths_rejected(bundle, relative):
    root, manifest = bundle
    manifest["artifacts"][relative] = "0" * 64
    _write(root, manifest)
    with pytest.raises(release.ReleaseError, match="Unrecognized release artifact"):
        release.verify_release(root)


def test_duplicate_index_key(bundle):
    root, _ = bundle
    (root / release.INDEX).write_text('{"version":"1.0.0","version":"1.0.0"}')
    with pytest.raises(release.ReleaseError, match="Duplicate"):
        release.verify_release(root)


def test_invalid_json(bundle):
    root, _ = bundle
    (root / release.INDEX).write_text("not json")
    with pytest.raises(release.ReleaseError, match="Unable to read"):
        release.verify_release(root)


def test_oversize_index(bundle):
    root, _ = bundle
    (root / release.INDEX).write_bytes(b" " * (release.MAX_INDEX_BYTES + 1))
    with pytest.raises(release.ReleaseError, match="size limit"):
        release.verify_release(root)


@pytest.mark.parametrize("changes", [
    {"schema_version": True}, {"schema_version": 2}, {"version": "../1.0.0"},
    {"version": 123}, {"version": "1.0.0rc1"},
])
def test_invalid_manifest_version(bundle, changes):
    root, manifest = bundle
    _write(root, {**manifest, **changes})
    with pytest.raises(release.ReleaseError, match="Unsupported release manifest version"):
        release.verify_release(root)


def test_invalid_digest(bundle):
    root, manifest = bundle
    manifest["artifacts"][APP] = "abc"
    _write(root, manifest)
    with pytest.raises(release.ReleaseError, match="Invalid release artifact digest"):
        release.verify_release(root)


def test_unindexed_dependency_rejected(bundle):
    root, manifest = bundle
    manifest["targets"]["cp312-linux-x86_64"]["runtime"].append("release/wheelhouse/bad.whl")
    _write(root, manifest)
    with pytest.raises(release.ReleaseError, match="Invalid or duplicate"):
        release.verify_release(root)


def test_duplicate_dependency_rejected(bundle):
    root, manifest = bundle
    manifest["targets"]["cp312-linux-x86_64"]["development"].append(PIP)
    _write(root, manifest)
    with pytest.raises(release.ReleaseError, match="Invalid or duplicate"):
        release.verify_release(root)


def test_extra_artifact_not_in_targets_rejected(bundle):
    root, manifest = bundle
    relative = "release/wheelhouse/extra-1.0-py3-none-any.whl"
    (root / relative).write_bytes(b"extra")
    manifest["artifacts"][relative] = hashlib.sha256(b"extra").hexdigest()
    _write(root, manifest)
    with pytest.raises(release.ReleaseError, match="inventory does not match"):
        release.verify_release(root)


def test_unsupported_platform(monkeypatch):
    monkeypatch.setattr(release.platform, "system", lambda: "Darwin")
    with pytest.raises(release.ReleaseError, match="Offline bundle requires"):
        release.current_target()


@pytest.mark.parametrize("libc", [("musl", "1.2"), ("glibc", "2.17"), ("glibc", "bad")])
def test_unsupported_libc(monkeypatch, libc):
    monkeypatch.setattr(release.platform, "libc_ver", lambda: libc)
    with pytest.raises(release.ReleaseError, match="Offline bundle requires"):
        release.current_target()


def test_refuses_existing_venv(bundle, monkeypatch):
    root, _ = bundle
    monkeypatch.setattr(release, "current_target", lambda: "cp312-linux-x86_64")
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
    existing = root / "existing"
    existing.mkdir()
    marker = existing / "keep"
    marker.write_text("preserve")
    with pytest.raises(release.ReleaseError, match="new virtual environment"):
        release.install(root, existing)
    assert marker.read_text() == "preserve"


def test_checksum_failure_leaves_no_install_directory(bundle):
    root, _ = bundle
    (root / APP).write_bytes(b"tampered")
    with pytest.raises(release.ReleaseError, match="Checksum mismatch"):
        release.install(root, root / "new")
    assert not (root / "new").exists()


@pytest.mark.parametrize("development", [False, True])
def test_local_only_install_arguments(bundle, monkeypatch, development):
    root, _ = bundle
    monkeypatch.setattr(release, "current_target", lambda: "cp312-linux-x86_64")
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
    calls = []

    class Builder:
        def __init__(self, **kwargs):
            assert kwargs["with_pip"] is False

        def create(self, path):
            (path / "bin").mkdir()

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))

    monkeypatch.setattr(release.venv, "EnvBuilder", Builder)
    monkeypatch.setattr(release.subprocess, "run", fake_run)
    destination = root / "new"
    assert release.install(root, destination, development=development) == destination / "bin/python"
    assert len(calls) == 3
    first, kwargs = calls[0]
    assert "--no-index" in first and "--no-deps" in first and "--isolated" in first
    assert str(root / APP) in first and str(root / PIP) in first
    assert (str(root / DEV) in first) is development
    assert kwargs["env"]["PYTHONPATH"] == str(root / PIP)
    assert "--index-url" not in first
    assert all(call[1]["check"] is True for call in calls)
    assert "PYTHONPATH" not in calls[1][1]["env"]
    assert destination.is_dir()


@pytest.mark.parametrize("development", [False, True])
def test_install_subprocess_failure_preserves_created_directory(bundle, monkeypatch, development):
    root, _ = bundle
    monkeypatch.setattr(release, "current_target", lambda: "cp312-linux-x86_64")
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
    class Builder:
        def __init__(self, **kwargs):
            pass

        def create(self, path):
            (path / "failure-marker").touch()

    def fail(*args, **kwargs):
        raise release.subprocess.CalledProcessError(1, ["pip"])

    monkeypatch.setattr(release.venv, "EnvBuilder", Builder)
    monkeypatch.setattr(release.subprocess, "run", fail)
    destination = root / "new"
    with pytest.raises(release.ReleaseError, match="left in place"):
        release.install(root, destination, development=development)
    assert (destination / "failure-marker").exists()
