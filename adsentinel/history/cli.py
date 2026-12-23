"""Explicit local evidence assessments and history queries (no network access)."""

import json
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter, ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.history.export import export_history
from adsentinel.history.models import (
    HistoryError,
    Profile,
    SnapshotID,
    compare_snapshots,
    create_snapshot,
)
from adsentinel.history.store import SnapshotStore

history_app = typer.Typer(help="Record and compare aggregate offline posture snapshots.")
DBOption = Annotated[Path, typer.Option("--database", "-d", help="Private local SQLite database.")]
ProfileOption = Annotated[
    str, typer.Option("--profile", "-p", help="Non-sensitive assessment profile label.")
]


def _emit(data: object) -> None:
    typer.echo(json.dumps(data, indent=2, allow_nan=False))


def _error(exc: Exception) -> None:
    # Only HistoryError messages are controlled, fixed strings.
    message = str(exc) if isinstance(exc, HistoryError) else "Invalid input or offline assessment."
    typer.echo(message, err=True)
    raise typer.Exit(code=2)


@history_app.command("record")
def record(
    configuration: Annotated[
        Path, typer.Option("--config", "-c", help="Explicit local evidence manifest.")
    ],
    profile: ProfileOption,
    database: DBOption = Path("private/posture.sqlite3"),
    baseline: Annotated[Path | None, typer.Option("--baseline", "-b")] = None,
    require_complete: Annotated[bool, typer.Option("--require-complete")] = False,
    fail_on_findings: Annotated[bool, typer.Option("--fail-on-findings")] = False,
):
    """Assess supplied evidence once and append an aggregate snapshot."""
    try:
        TypeAdapter(Profile).validate_python(profile, strict=True)
        manifest = load_collection_manifest(configuration)
        policy = load_baseline(baseline) if baseline is not None else SecurityBaseline()
        result = execute_manifest(manifest, baseline=policy)
        snapshot = create_snapshot(result, profile=profile, baseline=policy)
        SnapshotStore(database).append(snapshot)
    except (HistoryError, CollectionError, BaselineImportError, ValidationError, OSError, ValueError) as exc:
        _error(exc)
    _emit(snapshot.summary())
    # Like audit/assess, strict exit conditions are evaluated after retaining results.
    if require_complete and not snapshot.is_complete:
        raise typer.Exit(code=3)
    if fail_on_findings and snapshot.status.failed:
        raise typer.Exit(code=1)


@history_app.command("list")
def list_history(
    profile: ProfileOption,
    database: DBOption = Path("private/posture.sqlite3"),
    limit: Annotated[int, typer.Option("--limit", min=1, max=100)] = 20,
):
    """Read recent snapshots for an explicit profile, newest first."""
    try:
        TypeAdapter(Profile).validate_python(profile, strict=True)
        records = SnapshotStore(database).list(profile=profile, limit=limit)
    except (HistoryError, ValidationError) as exc:
        _error(exc)
    _emit([snapshot.summary() for snapshot in records])


@history_app.command("compare")
def compare(
    before: Annotated[str, typer.Option("--before", help="Earlier snapshot ID.")],
    after: Annotated[str, typer.Option("--after", help="Later snapshot ID.")],
    database: DBOption = Path("private/posture.sqlite3"),
):
    """Compare two chronologically ordered snapshots of the same assessment scope and policy."""
    try:
        TypeAdapter(SnapshotID).validate_python(before, strict=True)
        TypeAdapter(SnapshotID).validate_python(after, strict=True)
        store = SnapshotStore(database)
        comparison = compare_snapshots(store.get(before), store.get(after))
    except (HistoryError, ValidationError) as exc:
        _error(exc)
    _emit(comparison)


@history_app.command("export")
def export(
    profile: ProfileOption,
    output: Annotated[Path, typer.Option("--output", "-o", help="New CSV output file.")],
    database: DBOption = Path("private/posture.sqlite3"),
    limit: Annotated[int, typer.Option("--limit", min=1, max=100)] = 100,
):
    """Export the latest aggregate snapshots in chronological order."""
    try:
        TypeAdapter(Profile).validate_python(profile, strict=True)
        snapshots = SnapshotStore(database).list(profile=profile, limit=limit)
        export_history(snapshots, output)
    except (HistoryError, ValidationError) as exc:
        _error(exc)
    _emit({"exported_snapshots": len(snapshots), "format": "csv"})
