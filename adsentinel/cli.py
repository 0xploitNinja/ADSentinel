from pathlib import Path
from typing import Annotated

import typer
from jinja2 import TemplateError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from adsentinel import __version__
from adsentinel.collectors.access import AccessMode, AccessPolicy
from adsentinel.collectors.access_guard import validate_collection_access
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.baseline_import import (
    BaselineImportError,
    load_baseline,
)
from adsentinel.collectors.configuration import (
    AssessmentScope,
    CollectionConfiguration,
    EvidenceInput,
    Platform,
)
from adsentinel.collectors.enumeration.enumerate_cli import enumerate as enumerate_cmd
from adsentinel.collectors.evidence_cli import evidence_app
from adsentinel.collectors.feed_cli import feed_app
from adsentinel.collectors.file_import import (
    ConfigurationImportError,
    load_configuration,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.live_cli import live
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.collectors.models import EvidenceSource
from adsentinel.collectors.posture_cli import posture
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.compliance.aggregation import (
    summarize_scoped_compliance,
)
from adsentinel.compliance.loader import (
    ComplianceCatalogError,
    load_default_catalog,
)
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.registry import build_engine
from adsentinel.history.cli import history_app
from adsentinel.reporting.html_report import export_html_report
from adsentinel.reporting.json_report import export_json_report
from adsentinel.reporting.scoped_html_report import (
    export_scoped_html_report,
)
from adsentinel.reporting.scoped_json_report import (
    export_scoped_json_report,
)

app = typer.Typer(
    name="adsentinel",
    help="Active Directory Security Posture Management Framework",
    no_args_is_help=True,
)

app.add_typer(history_app, name="history")
app.add_typer(evidence_app, name="evidence")
app.add_typer(feed_app, name="feed")
app.command("live")(live)
app.command("enumerate")(enumerate_cmd)
app.command("posture")(posture)

console = Console()


@app.command()
def info():
    """Display ADSentinel project information."""

    console.print(
        Panel.fit(
            "[bold green]ADSentinel[/bold green]\n"
            "Active Directory Security Posture Management\n"
            "[dim]By: 0xploitNinja[/dim]\n\n"
            f"Version: {__version__}\n"
            "Mode: Offline Security Assessment",
            border_style="green",
        )
    )


@app.command()
def version():
    """Display the current version."""

    console.print(f"ADSentinel v{__version__}")


@app.command()
def audit(
    configuration: Annotated[
        Path,
        typer.Option(
            "--config", "-c",
            help="Offline JSON configuration file.",
        ),
    ],
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline", "-b",
            help="Custom JSON security baseline.",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o",
            help="Export assessment results to JSON or HTML.",
        ),
    ] = None,
    fail_on_findings: Annotated[
        bool,
        typer.Option(
            "--fail-on-findings",
            help="Return exit code 1 when controls fail.",
        ),
    ] = False,
    require_complete: Annotated[
        bool,
        typer.Option(
            "--require-complete",
            help="Return exit code 3 for incomplete assessments.",
        ),
    ] = False,
):
    """Audit an offline Active Directory configuration."""

    try:
        config = load_configuration(configuration)

        policy_baseline = (
            load_baseline(baseline)
            if baseline is not None
            else None
        )

    except (
        ConfigurationImportError,
        BaselineImportError,
    ) as exc:
        console.print(str(exc), style="red", markup=False)
        raise typer.Exit(code=2) from None

    engine = build_engine(policy_baseline)

    result = engine.run(
        config.domain,
        config.assessment_data(),
    )

    try:
        mapper = ComplianceMapper(load_default_catalog())
        inventory = engine.run("inventory.example.com", {})
        mapper.validate_inventory(inventory)
        result = mapper.enrich(result)
    except (ComplianceCatalogError, ValueError):
        console.print(
            "Unable to initialize compliance mappings.",
            style="red",
        )
        raise typer.Exit(code=2) from None

    mapping = result.compliance_summary

    console.print(
        f"Mapped controls: {mapping['mapped_controls']}/"
        f"{mapping['total_controls']}"
    )

    console.print(
        f"Mapping coverage: {mapping['mapping_coverage']}%"
    )

    console.print(
        f"Compliance catalog: {mapping['catalog_version']}"
    )

    console.print(
        "Mappings are informative and do not establish compliance."
    )

    table = Table(title="ADSentinel Security Assessment")

    table.add_column("Control ID")
    table.add_column("Security Control")
    table.add_column("Severity")
    table.add_column("Observed")
    table.add_column("Expected")
    table.add_column("Status")

    styles = {
        "Pass": "green",
        "Fail": "red",
        "Not Assessed": "yellow",
        "Not Applicable": "dim",
        "Error": "red",
    }

    for finding in result.findings:
        status = finding.status.value

        table.add_row(
            finding.finding_id,
            finding.title,
            finding.severity.value,
            str(finding.observed_value),
            str(finding.expected_value),
            f"[{styles.get(status, 'white')}]{status}[/]",
        )

    console.print(f"Domain: {result.domain}", markup=False)
    console.print(table)

    console.print(f"Total controls: {result.total_checks}")
    console.print(f"Passed: {result.passed_checks}")
    console.print(f"Failed: {result.failed_checks}")

    score = result.security_score

    console.print(
        f"Control pass rate: {score}%"
        if score is not None
        else "Control pass rate: N/A"
    )

    completeness = result.assessment_completeness

    console.print(
        f"Assessment completeness: {completeness}%"
        if completeness is not None
        else "Assessment completeness: N/A"
    )

    console.print(
        f"Assessed controls: "
        f"{result.assessed_checks}/{result.applicable_checks}"
    )

    console.print(
        "Assessment status: "
        + ("Complete" if result.is_complete else "Incomplete")
    )

    if output is not None:
        try:
            if output.suffix.lower() == ".html":
                path = export_html_report(result, output)
            elif output.suffix.lower() == ".json":
                path = export_json_report(result, output)
            else:
                raise ValueError("Unsupported report format.")

        except (OSError, ValueError):
            console.print(
                "Unable to create assessment report.",
                style="red",
            )
            raise typer.Exit(code=2) from None

        console.print(
            f"Report exported: {path}",
            style="green",
            markup=False,
        )

    if any(f.status.value == "Error" for f in result.findings):
        raise typer.Exit(code=2)

    if require_complete and not result.is_complete:
        console.print(
            "Assessment is incomplete.",
            style="yellow",
        )
        raise typer.Exit(code=3)

    if fail_on_findings and result.failed_checks:
        raise typer.Exit(code=1)



@app.command()
def collect(
    source: Annotated[
        str,
        typer.Option(
            "--source",
            help="Evidence source: windows or linux.",
        ),
    ],
    input_path: Annotated[
        Path,
        typer.Option(
            "--input", "-i",
            help="Supplied configuration evidence file.",
        ),
    ],
    domain: Annotated[
        str,
        typer.Option(
            "--domain", "-d",
            help="Declared assessment domain.",
        ),
    ],
    authorization: Annotated[
        str,
        typer.Option(
            "--authorization",
            help="Assessment authorization reference.",
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output", "-o",
            help="Export collection result to JSON.",
        ),
    ],
):
    """Import supplied Windows or Linux configuration evidence."""

    adapters = {
        "windows": (
            WindowsCollector,
            EvidenceSource.WINDOWS_EXPORT,
            Platform.WINDOWS,
        ),
        "linux": (
            LinuxCollector,
            EvidenceSource.LINUX_EXPORT,
            Platform.LINUX,
        ),
    }

    selected = adapters.get(source.lower())

    if selected is None:
        console.print(
            "Unsupported collection source.",
            style="red",
        )
        raise typer.Exit(code=2)

    collector_class, evidence_source, platform = selected

    try:
        if output.suffix.lower() != ".json":
            raise ValueError("Unsupported output format.")

        configuration = CollectionConfiguration(
            scope=AssessmentScope(
                domain=domain,
                authorization_reference=authorization,
            ),
            access_policy=AccessPolicy(
                mode=AccessMode.ADMINISTRATOR_EXPORT,
                authorization_reference=authorization,
            ),
            sources=(
                EvidenceInput(
                    source=evidence_source,
                    path=input_path,
                    platform=platform,
                ),
            ),
        )

        validated_paths = validate_collection_access(
            configuration
        )

        collector = collector_class()

        result = collector.collect(
            validated_paths[0],
            domain=domain,
        )

        payload = result.model_dump_json(indent=4)

        output.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with output.open("x", encoding="utf-8") as handle:
            handle.write(payload)
            handle.write("\n")

    except (CollectionError, OSError, ValueError):
        console.print(
            "Unable to import or export collection evidence.",
            style="red",
        )
        raise typer.Exit(code=2) from None

    console.print(
        Panel.fit(
            "[bold green]Evidence Collection Completed[/bold green]",
            border_style="green",
        )
    )

    console.print(
        f"Domain: {result.configuration.domain}",
        markup=False,
    )

    console.print(
        f"Collector: {result.collector_id}",
        markup=False,
    )

    console.print(
        f"Collection ID: {result.collection_id}",
        markup=False,
    )

    console.print(
        f"Evidence records: {len(result.evidence)}"
    )

    for evidence in result.evidence:
        console.print(
            f"Evidence status: {evidence.status.value}",
            markup=False,
        )

        console.print(
            f"SHA-256: {evidence.sha256}",
            markup=False,
        )

    for warning in result.warnings:
        console.print(
            f"Warning: {warning}",
            style="yellow",
            markup=False,
        )

    console.print(
        f"Collection exported: {output}",
        style="green",
        markup=False,
    )



@app.command()
def assess(
    configuration: Annotated[
        Path,
        typer.Option(
            "--config", "-c",
            help="Offline collection manifest.",
        ),
    ],
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline", "-b",
            help="Custom JSON security baseline.",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o",
            help="Export scoped assessment to JSON or HTML.",
        ),
    ] = None,
    fail_on_findings: Annotated[
        bool,
        typer.Option(
            "--fail-on-findings",
            help="Return exit code 1 when controls fail.",
        ),
    ] = False,
    require_complete: Annotated[
        bool,
        typer.Option(
            "--require-complete",
            help="Return exit code 3 for incomplete assessments.",
        ),
    ] = False,
):
    """Assess multiple supplied configuration evidence sources."""

    try:
        manifest = load_collection_manifest(
            configuration
        )

        policy_baseline = (
            load_baseline(baseline)
            if baseline is not None
            else None
        )

        result = execute_manifest(
            manifest,
            baseline=policy_baseline,
        )

    except (
        CollectionError,
        BaselineImportError,
        OSError,
        ValueError,
    ):
        console.print(
            "Unable to complete scoped assessment.",
            style="red",
        )
        raise typer.Exit(code=2) from None

    aggregation = result.aggregation

    try:
        compliance = summarize_scoped_compliance(
            aggregation
        )
    except ValueError:
        console.print(
            "Unable to summarize compliance mappings.",
            style="red",
        )
        raise typer.Exit(code=2) from None

    console.print(
        Panel.fit(
            "[bold green]ADSentinel Scoped Assessment[/bold green]",
            border_style="green",
        )
    )

    console.print(
        f"Domain: {result.domain}",
        markup=False,
    )

    console.print(
        f"Applicability catalog: {result.applicability_version}",
        markup=False,
    )

    console.print(
        "Mode: Offline evidence assessment"
    )

    table = Table(title="Assessment Scope Summary")

    table.add_column("Scope")
    table.add_column("Controls")
    table.add_column("Passed")
    table.add_column("Failed")
    table.add_column("Pass Rate")
    table.add_column("Completeness")
    table.add_column("Status")

    for scoped in aggregation.assessments:
        assessment = scoped.assessment

        scope_name = (
            scoped.controller_id
            if scoped.controller_id is not None
            else "Domain"
        )

        score = assessment.security_score
        completeness = assessment.assessment_completeness

        table.add_row(
            scope_name,
            str(assessment.total_checks),
            str(assessment.passed_checks),
            str(assessment.failed_checks),
            f"{score}%" if score is not None else "N/A",
            (
                f"{completeness}%"
                if completeness is not None
                else "N/A"
            ),
            (
                "[green]Complete[/green]"
                if scoped.is_complete
                else "[yellow]Incomplete[/yellow]"
            ),
        )

    console.print(table)

    summary = Table(title="Aggregated Assessment Summary")

    summary.add_column("Metric")
    summary.add_column("Value")

    metrics = {
        "Assessment scopes": aggregation.scope_count,
        "Domain controllers": aggregation.controller_count,
        "Total control instances": aggregation.total_checks,
        "Applicable control instances": aggregation.applicable_checks,
        "Assessed control instances": aggregation.assessed_checks,
        "Passed": aggregation.passed_checks,
        "Failed": aggregation.failed_checks,
        "Evidence conflicts": result.normalization.total_conflicts,
        "Unknown evidence sources": aggregation.unknown_collection_count,
        "Unclassified controls": len(result.unclassified_controls),
        "Control pass rate": (
            f"{aggregation.control_pass_rate}%"
            if aggregation.control_pass_rate is not None
            else "N/A"
        ),
        "Assessment completeness": (
            f"{aggregation.assessment_completeness}%"
            if aggregation.assessment_completeness is not None
            else "N/A"
        ),
        "Assessment status": (
            "Complete"
            if result.is_complete
            else "Incomplete"
        ),
    }

    for metric, value in metrics.items():
        summary.add_row(metric, str(value))

    console.print(summary)

    statuses = Table(title="Control Status Distribution")

    statuses.add_column("Status")
    statuses.add_column("Count")

    for status, count in aggregation.status_counts.items():
        statuses.add_row(status, str(count))

    console.print(statuses)

    console.print(
        Panel.fit(
            "[bold green]Compliance Mapping Summary[/bold green]",
            border_style="green",
        )
    )

    console.print(
        f"Compliance catalog: {compliance['catalog_version'] or 'N/A'}",
        markup=False,
    )

    console.print(
        f"Unique mapped controls: "
        f"{compliance['unique_mapped_controls']}/"
        f"{compliance['unique_controls']}"
    )

    coverage = compliance["mapping_coverage"]

    console.print(
        f"Mapping coverage: {coverage}%"
        if coverage is not None
        else "Mapping coverage: N/A"
    )

    compliance_table = Table(
        title="Framework Mapping Coverage"
    )

    compliance_table.add_column("Framework")
    compliance_table.add_column("Unique Controls")
    compliance_table.add_column("References")
    compliance_table.add_column("Coverage")
    compliance_table.add_column("Instances")

    for framework, data in compliance["frameworks"].items():
        framework_coverage = data["mapping_coverage"]

        compliance_table.add_row(
            framework,
            str(data["unique_mapped_controls"]),
            str(data["unique_framework_references"]),
            (
                f"{framework_coverage}%"
                if framework_coverage is not None
                else "N/A"
            ),
            str(data["mapped_control_instances"]),
        )

    console.print(compliance_table)

    framework_status = Table(
        title="Mapped Control Assessment Status"
    )

    framework_status.add_column("Framework")
    framework_status.add_column("Pass")
    framework_status.add_column("Fail")
    framework_status.add_column("Not Assessed")
    framework_status.add_column("N/A")
    framework_status.add_column("Error")
    framework_status.add_column("Completeness")

    for framework, data in compliance["frameworks"].items():
        counts = data["status_counts"]
        completeness = data["assessment_completeness"]

        framework_status.add_row(
            framework,
            str(counts["Pass"]),
            str(counts["Fail"]),
            str(counts["Not Assessed"]),
            str(counts["Not Applicable"]),
            str(counts["Error"]),
            (
                f"{completeness}%"
                if completeness is not None
                else "N/A"
            ),
        )

    console.print(framework_status)

    console.print(
        compliance["interpretation"],
        style="yellow",
        markup=False,
    )

    console.print(
        "Applicability reflects ADSentinel scope policy, "
        "not regulatory applicability.",
        style="yellow",
        markup=False,
    )

    console.print(
        "Results apply only to supplied evidence and declared scopes.",
        style="yellow",
    )

    if output is not None:
        try:
            extension = output.suffix.lower()

            if extension == ".json":
                report_path = export_scoped_json_report(
                    result,
                    output,
                )
            elif extension == ".html":
                report_path = export_scoped_html_report(
                    result,
                    output,
                )
            else:
                raise ValueError(
                    "Unsupported report format."
                )

        except FileExistsError:
            console.print(
                "Report already exists. Overwrite refused.",
                style="red",
            )
            raise typer.Exit(code=2) from None

        except (OSError, ValueError, TemplateError):
            console.print(
                "Unable to export scoped assessment report.",
                style="red",
            )
            raise typer.Exit(code=2) from None

        console.print(
            f"Report exported: {report_path}",
            style="green",
            markup=False,
        )

    if require_complete and not result.is_complete:
        console.print(
            "Assessment is incomplete.",
            style="yellow",
        )
        raise typer.Exit(code=3)

    if fail_on_findings and aggregation.failed_checks:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
