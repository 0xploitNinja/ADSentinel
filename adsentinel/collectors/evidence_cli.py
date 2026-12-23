"""CLI for local evidence workbook preparation and readiness checks."""
import json
from pathlib import Path
from typing import Annotated

import typer

from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline
from adsentinel.collectors.evidence_workbook import (
    EvidenceWorkbookError,
    convert_workbook,
    export_template,
    summarize_evidence,
)
from adsentinel.collectors.file_import import ConfigurationImportError, load_configuration

evidence_app = typer.Typer(no_args_is_help=True, help="Prepare and preview supplied offline evidence.")


@evidence_app.command()
def template(
    domain: Annotated[str, typer.Option("--domain", help="Authorized assessment domain label.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="New .json or .csv file.")],
):
    """Create a blank evidence template. Nothing is marked as passing."""
    try:
        export_template(output, domain)
    except EvidenceWorkbookError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    typer.echo("Blank evidence template created.")


@evidence_app.command("import-csv")
def import_csv(
    source: Annotated[Path, typer.Option("--input", "-i", help="Completed local CSV workbook.")],
    domain: Annotated[str, typer.Option("--domain", help="Authorized assessment domain label.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="New .json configuration.")],
):
    """Convert explicitly supplied scalar evidence into the offline configuration schema."""
    try:
        convert_workbook(source, output, domain)
    except EvidenceWorkbookError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    typer.echo("Evidence configuration created.")


@evidence_app.command()
def validate(
    configuration: Annotated[Path, typer.Option("--config", "-c")],
    baseline: Annotated[Path | None, typer.Option("--baseline", "-b")] = None,
    require_complete: Annotated[bool, typer.Option("--require-complete")] = False,
):
    """Preview aggregate evidence completeness without printing sensitive field values."""
    try:
        config = load_configuration(configuration)
        policy = load_baseline(baseline) if baseline else None
        summary = summarize_evidence(config, policy)
    except (ConfigurationImportError, BaselineImportError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    typer.echo(json.dumps(summary, indent=2))
    if require_complete and not summary["is_complete"]:
        raise typer.Exit(3)
