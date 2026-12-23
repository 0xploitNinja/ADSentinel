"""Administrator-managed local evidence refresh commands."""

import json
import os
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter, ValidationError

from adsentinel.collectors.assessment_orchestrator import ScopedAssessmentResult
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline
from adsentinel.collectors.feed import FeedHealth, staged_feed
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.history.models import HistoryError, Profile, create_snapshot
from adsentinel.history.store import SnapshotStore
from adsentinel.reporting.scoped_html_report import generate_scoped_html_report
from adsentinel.reporting.scoped_json_report import generate_scoped_json_report

feed_app = typer.Typer(help="Refresh posture from explicit local administrator exports; no network.")
ManifestOption = Annotated[Path, typer.Option("--config", "-c", help="Local evidence manifest.")]
InboxOption = Annotated[Path, typer.Option("--inbox", help="Administrator-managed evidence directory.")]
AgeOption = Annotated[int, typer.Option("--max-age-minutes", min=1, max=10080)]


def _emit(data: dict) -> None:
    typer.echo(json.dumps(data, indent=2, allow_nan=False))


def _error(exc: Exception) -> None:
    message = str(exc) if isinstance(exc, CollectionError) else "Feed refresh failed."
    typer.echo(message, err=True)
    raise typer.Exit(code=2)


def _write_report(
    result: ScopedAssessmentResult, output: Path, health: FeedHealth,
) -> None:
    if output.suffix.lower() == ".json":
        report = generate_scoped_json_report(result)
        report["evidence_feed"] = health.summary()
        content = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
    elif output.suffix.lower() == ".html":
        content = generate_scoped_html_report(result)
    else:
        raise CollectionError("Feed report must use the .json or .html extension.")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                   "w", encoding="utf-8") as handle:
        handle.write(content)
        handle.write("\n")


@feed_app.command("check")
def check(
    configuration: ManifestOption,
    inbox: InboxOption,
    max_age_minutes: AgeOption = 60,
) -> None:
    """Check local source availability and file freshness, not AD connectivity."""
    try:
        manifest = load_collection_manifest(configuration)
        with staged_feed(manifest, inbox=inbox, max_age_minutes=max_age_minutes) as (_, health):
            summary = health.summary()
    except (CollectionError, OSError, ValueError) as exc:
        _error(exc)
    _emit(summary)


@feed_app.command("refresh")
def refresh(
    configuration: ManifestOption,
    inbox: InboxOption,
    profile: Annotated[str, typer.Option("--profile", "-p")],
    database: Annotated[Path, typer.Option("--database", "-d")] = Path("private/posture.sqlite3"),
    max_age_minutes: AgeOption = 60,
    baseline: Annotated[Path | None, typer.Option("--baseline", "-b")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    require_complete: Annotated[bool, typer.Option("--require-complete")] = False,
    fail_on_findings: Annotated[bool, typer.Option("--fail-on-findings")] = False,
) -> None:
    """Assess a fresh batch, optionally generate a report, and retain an aggregate snapshot."""
    try:
        TypeAdapter(Profile).validate_python(profile, strict=True)
        if output is not None:
            if output.exists() or output.is_symlink():
                raise CollectionError("Feed report already exists.")
            if output.suffix.lower() not in {".json", ".html"}:
                raise CollectionError("Feed report must use the .json or .html extension.")
        manifest = load_collection_manifest(configuration)
        policy = load_baseline(baseline) if baseline is not None else SecurityBaseline()
        with staged_feed(manifest, inbox=inbox, max_age_minutes=max_age_minutes) as (staged, health):
            result = execute_manifest(staged, baseline=policy)
        snapshot = create_snapshot(result, profile=profile, baseline=policy)
        if output is not None:
            _write_report(result, output, health)
        SnapshotStore(database).append(snapshot)
    except (CollectionError, HistoryError, BaselineImportError, ValidationError, OSError, ValueError) as exc:
        _error(exc)
    _emit({"evidence_feed": health.summary(), "snapshot": snapshot.summary()})
    if require_complete and not snapshot.is_complete:
        raise typer.Exit(code=3)
    if fail_on_findings and snapshot.status.failed:
        raise typer.Exit(code=1)
