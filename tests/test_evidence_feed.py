import json
import os
import shutil
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.feed import staged_feed
from adsentinel.collectors.manifest import load_collection_manifest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/expanded_assurance_configuration.json"
runner = CliRunner()


@pytest.fixture
def feed(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    source = inbox / "config.json"
    shutil.copyfile(FIXTURE, source)
    manifest = json.loads((ROOT / "examples/posture_complete_manifest.json").read_text())
    manifest["configuration"]["sources"][0]["path"] = source.name
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return inbox, source, manifest, path


def save(feed):
    _, _, manifest, path = feed
    path.write_text(json.dumps(manifest))
    return load_collection_manifest(path)


def invoke(feed, command, *args):
    inbox, _, _, path = feed
    return runner.invoke(app, ["feed", command, "-c", str(path), "--inbox", str(inbox), *args])


def test_health(feed):
    result = invoke(feed, "check")
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["source_count"] == 1
    assert summary["status"] == "ready"
    assert summary["network_collection"] is False
    assert summary["origin_independently_verified"] is False
    assert summary["freshness_basis"] == "local_file_modification_time"
    assert "lab.example.com" not in result.output
    assert "config.json" not in result.output


@pytest.mark.parametrize("extension", ["json", "html"])
def test_refresh(feed, tmp_path, extension):
    output = tmp_path / f"report.{extension}"
    database = tmp_path / "history.sqlite3"
    result = invoke(
        feed, "refresh", "-p", "lab", "-d", str(database), "-o", str(output),
        "--require-complete", "--fail-on-findings",
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["snapshot"]["completeness"] == 100.0
    assert report["snapshot"]["is_complete"] is True
    if extension == "json":
        full = json.loads(output.read_text())
        assert full["evidence_feed"]["network_collection"] is False
    else:
        assert "ADSentinel" in output.read_text()
    if os.name == "posix":
        assert output.stat().st_mode & 0o077 == 0
    entries = runner.invoke(
        app, ["history", "list", "-p", "lab", "-d", str(database)],
    )
    assert len(json.loads(entries.output)) == 1
    assert not invoke(feed, "refresh", "-p", "lab", "-d", str(database)).exit_code
    entries = runner.invoke(
        app, ["history", "list", "-p", "lab", "-d", str(database)],
    )
    assert len(json.loads(entries.output)) == 2


def test_stale(feed):
    _, source, _, _ = feed
    old = time.time() - 7200
    os.utime(source, (old, old))
    result = invoke(feed, "check", "--max-age-minutes", "60")
    assert result.exit_code == 2
    assert "stale" in result.output


def test_future(feed):
    _, source, _, _ = feed
    future = time.time() + 3600
    os.utime(source, (future, future))
    assert invoke(feed, "check").exit_code == 2


@pytest.mark.parametrize("path", ["../config.json", "/tmp/config.json"])
def test_inbox_containment(feed, path):
    feed[2]["configuration"]["sources"][0]["path"] = path
    save(feed)
    assert invoke(feed, "check").exit_code == 2


def test_missing(feed):
    feed[1].unlink()
    assert invoke(feed, "check").exit_code == 2


def test_symlink(feed, tmp_path):
    source = feed[1]
    target = tmp_path / "outside.json"
    source.rename(target)
    source.symlink_to(target)
    assert invoke(feed, "check").exit_code == 2


def test_oversized(feed):
    feed[1].write_bytes(b"x" * (5 * 1024 * 1024 + 1))
    assert invoke(feed, "check").exit_code == 2


def test_empty(feed):
    feed[1].write_bytes(b"")
    assert invoke(feed, "check").exit_code == 2


def test_non_regular(feed):
    feed[1].unlink()
    feed[1].mkdir()
    assert invoke(feed, "check").exit_code == 2


def test_wrong_extension(feed):
    feed[2]["configuration"]["sources"][0]["path"] = "wrong.inf"
    save(feed)
    assert invoke(feed, "check").exit_code == 2


def test_requires_administrator_policy(feed):
    feed[2]["configuration"]["access_policy"]["mode"] = "offline"
    save(feed)
    assert invoke(feed, "check").exit_code == 2


def test_duplicate_hardlink(feed):
    inbox, source, data, _ = feed
    second = inbox / "second.json"
    os.link(source, second)
    data["configuration"]["sources"].append({
        **data["configuration"]["sources"][0], "path": second.name,
    })
    data["evidence_scopes"].append(data["evidence_scopes"][0])
    save(feed)
    assert "Duplicate feed" in invoke(feed, "check").output


def test_private_staging_preserves_input(feed):
    inbox, source, _, path = feed
    original = source.read_bytes()
    with staged_feed(load_collection_manifest(path), inbox=inbox, max_age_minutes=60) as (staged, _):
        copied = staged.configuration.sources[0].path
        assert copied != source and copied.read_bytes() == original
        if os.name == "posix":
            assert copied.stat().st_mode & 0o077 == 0
        source.write_bytes(b"replacement")
        assert copied.read_bytes() == original
    assert not copied.exists()


@pytest.mark.parametrize("age", [0, 10081, True])
def test_age_validation(feed, age):
    with (
        pytest.raises(CollectionError),
        staged_feed(load_collection_manifest(feed[3]), inbox=feed[0], max_age_minutes=age),
    ):
        pytest.fail("Unexpected success")


def test_incomplete_keeps_snapshot(feed, tmp_path):
    shutil.copyfile(ROOT / "tests/fixtures/domain_configuration.json", feed[1])
    database = tmp_path / "history.sqlite3"
    result = invoke(feed, "refresh", "-p", "lab", "-d", str(database), "--require-complete")
    assert result.exit_code == 3
    snapshot = json.loads(result.output)["snapshot"]
    assert snapshot["is_complete"] is False
    assert database.is_file()


def test_stale_does_not_record(feed, tmp_path):
    old = time.time() - 7200
    os.utime(feed[1], (old, old))
    database = tmp_path / "history.sqlite3"
    assert invoke(feed, "refresh", "-p", "lab", "-d", str(database)).exit_code == 2
    assert not database.exists()


def test_report_not_overwritten(feed, tmp_path):
    output = tmp_path / "report.json"
    output.write_text("keep")
    database = tmp_path / "history.sqlite3"
    assert invoke(feed, "refresh", "-p", "lab", "-d", str(database), "-o", str(output)).exit_code == 2
    assert output.read_text() == "keep"
    assert not database.exists()


def test_malformed_evidence_rejected_on_refresh(feed, tmp_path):
    feed[1].write_text("invalid json")
    database = tmp_path / "history.sqlite3"
    assert invoke(feed, "refresh", "-p", "lab", "-d", str(database)).exit_code == 2
    assert not database.exists()
