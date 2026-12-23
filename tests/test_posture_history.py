"""Tests for privacy, comparison validity, persistence, and CLI compatibility."""

import csv
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.history.export import export_history
from adsentinel.history.models import (
    HistoryError,
    Snapshot,
    StatusTotals,
    compare_snapshots,
    create_snapshot,
)
from adsentinel.history.store import SnapshotStore

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "examples/collection_manifest.json"
runner = CliRunner()


@pytest.fixture
def sample():
    manifest = load_collection_manifest(MANIFEST)
    baseline = SecurityBaseline()
    result = execute_manifest(manifest, baseline=baseline)
    return create_snapshot(result, profile="lab", baseline=baseline)


@pytest.fixture
def pair(sample):
    later = sample.model_copy(update={
        "snapshot_id": "b" * 32,
        "recorded_at": sample.recorded_at + timedelta(seconds=1),
        "status": StatusTotals(passed=8, failed=1, not_assessed=127, not_applicable=14, errors=0),
    })
    return sample, later


def test_summary_exact_counts(sample):
    summary = sample.summary()
    assert summary["total_controls"] == 150
    assert summary["assessed_controls"] == 9
    assert summary["applicable_controls"] == 136
    assert summary["passed"] == 9
    assert summary["pass_rate"] == 100
    assert summary["completeness"] == 6.62
    assert not summary["is_complete"]


def test_snapshot_never_retains_raw_evidence(sample):
    data = sample.model_dump_json()
    for secret in ("lab.example.com", "LAB-TEST", "tests/fixtures", "ADS-", "evidence_reference"):
        assert secret not in data
    assert "scope_fingerprint" not in sample.summary()
    assert "policy_fingerprint" not in sample.summary()


@pytest.mark.parametrize("fields", [
    {"profile": "../bad"},
    {"profile": "bad\nline"},
    {"snapshot_id": "bad"},
    {"controllers": 999},
    {"scopes": 0},
    {"is_complete": True},
    {"scope_fingerprint": "invalid"},
    {"recorded_at": datetime.now(timezone(timedelta(hours=5)))},
])
def test_inconsistent_snapshot_rejected(sample, fields):
    invalid = {**sample.model_dump(), **fields}
    with pytest.raises(ValidationError):
        Snapshot.model_validate(invalid)


@pytest.mark.parametrize("count", [-1, True, "1", 1_000_001])
def test_status_counts_strict(count):
    with pytest.raises(ValidationError):
        StatusTotals(passed=count, failed=0, not_assessed=0, not_applicable=0, errors=0)


def test_empty_rates():
    status = StatusTotals(passed=0, failed=0, not_assessed=0, not_applicable=0, errors=0)
    assert status.pass_rate is None
    assert status.completeness is None


def test_compare_status_deltas(pair):
    before, after = pair
    result = compare_snapshots(before, after)
    assert result["deltas"]["passed"] == -1
    assert result["deltas"]["failed"] == 1
    assert result["deltas"]["pass_rate_percentage_points"] == -11.11
    assert result["deltas"]["completeness_percentage_points"] == 0
    assert any("incomplete" in item for item in result["cautions"])


def test_comparison_denominator_change(pair):
    before, after = pair
    status = StatusTotals(passed=1, failed=0, not_assessed=71, not_applicable=15, errors=0)
    result = compare_snapshots(before, after.model_copy(update={"status": status}))
    assert any("applicable-control denominator" in item for item in result["cautions"])
    assert any("assessed-control denominator" in item for item in result["cautions"])


def test_undefined_rate_delta(pair):
    before, after = pair
    status = StatusTotals(passed=0, failed=0, not_assessed=136, not_applicable=14, errors=0)
    result = compare_snapshots(before, after.model_copy(update={"status": status}))
    assert result["deltas"]["pass_rate_percentage_points"] is None


@pytest.mark.parametrize(("changes", "message"), [
    ({"profile": "other"}, "different profiles"),
    ({"scope_fingerprint": "c" * 64}, "scope inventory changed"),
    ({"policy_fingerprint": "d" * 64}, "policy or inventory changed"),
])
def test_compare_rejects_mismatches(pair, changes, message):
    before, after = pair
    with pytest.raises(HistoryError, match=message):
        compare_snapshots(before, after.model_copy(update=changes))


def test_comparison_rejects_reverse_or_duplicate(pair):
    before, after = pair
    for first, second in ((after, before), (before, before)):
        with pytest.raises(HistoryError, match="chronological"):
            compare_snapshots(first, second)


def test_baseline_fingerprint_changes(sample):
    baseline = SecurityBaseline.model_validate({"password_policy": {"minimum_password_length": 16}})
    result = execute_manifest(load_collection_manifest(MANIFEST), baseline=baseline)
    changed = create_snapshot(result, profile="lab", baseline=baseline)
    assert sample.policy_fingerprint != changed.policy_fingerprint
    assert sample.summary()["comparison_group"] != changed.summary()["comparison_group"]
    assert sample.scope_fingerprint == changed.scope_fingerprint
    with pytest.raises(HistoryError, match="policy or inventory"):
        compare_snapshots(sample, changed)


def test_scope_fingerprint_stable_on_reassessment(sample):
    result = execute_manifest(load_collection_manifest(MANIFEST))
    repeated = create_snapshot(result, profile="lab", baseline=SecurityBaseline())
    assert sample.scope_fingerprint == repeated.scope_fingerprint
    assert sample.policy_fingerprint == repeated.policy_fingerprint
    assert sample.summary()["comparison_group"] == repeated.summary()["comparison_group"]
    assert sample.snapshot_id != repeated.snapshot_id


def test_store_roundtrip_and_order(tmp_path, pair):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    before, after = pair
    store.append(before)
    store.append(after)
    assert store.list(profile="lab") == (after, before)
    assert store.list(profile="lab", limit=1) == (after,)
    assert store.get(before.snapshot_id) == before
    assert store.list(profile="other") == ()
    if os.name == "posix":
        assert store.path.stat().st_mode & 0o077 == 0
    data = store.path.read_bytes()
    assert b"lab.example.com" not in data
    assert b"LAB-TEST" not in data


def test_store_duplicate_refused(tmp_path, sample):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    store.append(sample)
    with pytest.raises(HistoryError):
        store.append(sample)
    assert store.list(profile="lab") == (sample,)


def test_missing_db_read_does_not_create(tmp_path):
    store = SnapshotStore(tmp_path / "missing.sqlite3")
    with pytest.raises(HistoryError):
        store.list(profile="lab")
    assert not store.path.exists()


def test_unrelated_db_preserved(tmp_path, sample):
    path = tmp_path / "other.sqlite3"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE unrelated (value TEXT)")
        connection.execute("INSERT INTO unrelated VALUES ('preserve')")
    path.chmod(0o600)
    original = path.read_bytes()
    with pytest.raises(HistoryError, match="Not a supported"):
        SnapshotStore(path).append(sample)
    assert original == path.read_bytes()


def test_symlink_rejected(tmp_path, sample):
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"keep")
    path = tmp_path / "link.sqlite3"
    path.symlink_to(target)
    with pytest.raises(HistoryError, match="symbolic link"):
        SnapshotStore(path).append(sample)
    assert target.read_bytes() == b"keep"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission behavior")
def test_nonprivate_database_refused(tmp_path, sample):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    store.append(sample)
    store.path.chmod(0o644)
    with pytest.raises(HistoryError, match="permissions"):
        store.list(profile="lab")


def test_unknown_snapshot_rejected(tmp_path, sample):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    store.append(sample)
    with pytest.raises(HistoryError, match="not found"):
        store.get("0" * 32)


@pytest.mark.parametrize("limit", [0, 101, True])
def test_invalid_list_limit(tmp_path, limit):
    with pytest.raises(HistoryError, match="limit"):
        SnapshotStore(tmp_path / "history.sqlite3").list(profile="lab", limit=limit)


def test_corrupted_payload_rejected(tmp_path, sample):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    store.append(sample)
    with closing(sqlite3.connect(store.path)) as connection, connection:
        connection.execute("UPDATE snapshots SET payload='{}'")
    with pytest.raises(HistoryError, match="Invalid snapshot payload"):
        store.get(sample.snapshot_id)


def test_mismatched_index_rejected(tmp_path, sample):
    store = SnapshotStore(tmp_path / "history.sqlite3")
    store.append(sample)
    with closing(sqlite3.connect(store.path)) as connection, connection:
        connection.execute("UPDATE snapshots SET profile='other'")
    with pytest.raises(HistoryError, match="index and payload"):
        store.get(sample.snapshot_id)


def test_csv_export_order_and_privacy(tmp_path, pair):
    before, after = pair
    path = tmp_path / "history.csv"
    export_history((after, before), path)
    with path.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["snapshot_id"] for row in rows] == [before.snapshot_id, after.snapshot_id]
    assert rows[1]["failed"] == "1"
    assert "scope_fingerprint" not in rows[0]
    assert rows[0]["comparison_group"] == rows[1]["comparison_group"]
    assert "lab.example.com" not in path.read_text()
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(HistoryError, match="overwrite refused"):
        export_history((before,), path)
    with path.open(newline="") as handle:
        assert len(list(csv.DictReader(handle))) == 2


def test_csv_bad_extension(tmp_path, sample):
    with pytest.raises(HistoryError, match="csv destination"):
        export_history((sample,), tmp_path / "history.html")


def test_cli_record_list_compare_export(tmp_path):
    db = tmp_path / "history.sqlite3"
    args = ["history", "record", "-c", str(MANIFEST), "-p", "lab", "-d", str(db)]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    before = json.loads(first.stdout)
    second = runner.invoke(app, [*args, "--require-complete"])
    assert second.exit_code == 3, second.output
    after = json.loads(second.stdout)
    listing = runner.invoke(app, ["history", "list", "-p", "lab", "-d", str(db)])
    assert listing.exit_code == 0
    assert [item["snapshot_id"] for item in json.loads(listing.stdout)] == [
        after["snapshot_id"], before["snapshot_id"],
    ]
    comparison = runner.invoke(app, [
        "history", "compare", "--before", before["snapshot_id"],
        "--after", after["snapshot_id"], "-d", str(db),
    ])
    assert comparison.exit_code == 0, comparison.output
    assert json.loads(comparison.stdout)["deltas"]["passed"] == 0
    output = tmp_path / "history.csv"
    export = runner.invoke(app, ["history", "export", "-p", "lab", "-d", str(db), "-o", str(output)])
    assert export.exit_code == 0, export.output
    assert json.loads(export.stdout)["exported_snapshots"] == 2
    assert output.exists()


def test_cli_error_does_not_create_history(tmp_path):
    db = tmp_path / "history.sqlite3"
    result = runner.invoke(app, [
        "history", "record", "-c", str(tmp_path / "nonexistent.json"), "-p", "lab", "-d", str(db),
    ])
    assert result.exit_code == 2
    assert not db.exists()


@pytest.mark.parametrize("command", ["record", "list", "export"])
def test_cli_invalid_profile(tmp_path, command):
    db = tmp_path / "history.sqlite3"
    args = ["history", command, "-p", "../invalid", "-d", str(db)]
    if command == "record":
        args += ["-c", str(MANIFEST)]
    elif command == "export":
        args += ["-o", str(tmp_path / "out.csv")]
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert not db.exists()


def test_cli_bad_compare_id(tmp_path):
    result = runner.invoke(app, [
        "history", "compare", "--before", "bad", "--after", "bad", "-d", str(tmp_path / "db"),
    ])
    assert result.exit_code == 2


def test_build_two_cli_preserves_existing_assess():
    result = runner.invoke(app, ["assess", "-c", str(MANIFEST)])
    assert result.exit_code == 0
    assert "Offline evidence assessment" in result.output


def test_cli_strict_failure_precedence(tmp_path):
    """Incomplete assessment with a failed control records history, then returns 3."""
    evidence = json.loads((ROOT / "tests/fixtures/domain_configuration.json").read_text())
    evidence["password_policy"]["minimum_password_length"] = 8
    source = tmp_path / "evidence.json"
    source.write_text(json.dumps(evidence))
    manifest = json.loads(MANIFEST.read_text())
    manifest["configuration"]["sources"] = [{
        "source": "linux_export", "platform": "linux", "path": str(source),
    }]
    manifest["evidence_scopes"] = [manifest["evidence_scopes"][0]]
    config = tmp_path / "manifest.json"
    config.write_text(json.dumps(manifest))
    db = tmp_path / "history.sqlite3"
    args = ["history", "record", "-c", str(config), "-p", "lab", "-d", str(db), "--fail-on-findings"]
    failed = runner.invoke(app, args)
    assert failed.exit_code == 1, failed.output
    assert json.loads(failed.stdout)["failed"] >= 1
    strict = runner.invoke(app, [*args, "--require-complete"])
    assert strict.exit_code == 3, strict.output
    assert len(SnapshotStore(db).list(profile="lab")) == 2


def test_cli_synthetic_complete_followup(tmp_path):
    db = tmp_path / "history.sqlite3"
    args = ["history", "record", "-p", "lab", "-d", str(db), "-c"]
    first = runner.invoke(app, [*args, str(MANIFEST)])
    second = runner.invoke(app, [
        *args, str(ROOT / "examples/posture_complete_manifest.json"), "--require-complete",
        "--fail-on-findings",
    ])
    assert first.exit_code == 0 and second.exit_code == 0, second.output
    prior = json.loads(first.stdout)
    current = json.loads(second.stdout)
    assert current["is_complete"]
    assert current["completeness"] == 100.0
    assert current["passed"] == 136
    assert current["failed"] == 0
    result = runner.invoke(app, [
        "history", "compare", "--before", prior["snapshot_id"],
        "--after", current["snapshot_id"], "-d", str(db),
    ])
    assert result.exit_code == 0, result.output
    comparison = json.loads(result.stdout)
    assert comparison["deltas"]["completeness_percentage_points"] == 93.38
    assert comparison["deltas"]["passed"] == 127
    assert any("denominator changed" in item for item in comparison["cautions"])


def test_append_rejects_invalid_model_copy(tmp_path, sample):
    invalid = sample.model_copy(update={"is_complete": True})
    store = SnapshotStore(tmp_path / "history.sqlite3")
    with pytest.raises(HistoryError, match="Invalid snapshot payload"):
        store.append(invalid)
    assert not store.path.exists()
