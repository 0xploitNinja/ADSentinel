from collections import Counter
from pathlib import Path

from jinja2 import (
    Environment,
    PackageLoader,
    StrictUndefined,
    select_autoescape,
)

from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
)
from adsentinel.reporting.scoped_json_report import (
    generate_scoped_json_report,
)


def build_scoped_report_context(
    result: ScopedAssessmentResult,
) -> dict:
    """Prepare scoped assessment data for HTML rendering."""

    report = generate_scoped_json_report(result)

    severity_counts = Counter()
    category_counts = {}

    for scope in report["scopes"]:
        scope["display_name"] = (
            scope["scope"]["controller_id"]
            or "Domain"
        )

        findings = scope["assessment"]["findings"]

        scope["failed_findings"] = [
            finding
            for finding in findings
            if finding["status"] == "Fail"
        ]

        scope["conflicts"] = [
            observation
            for observation
            in scope["normalization"]["observations"]
            if observation["status"] == "Conflict"
        ]

        for finding in findings:
            category = category_counts.setdefault(
                finding["category"],
                {
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "not_assessed": 0,
                    "not_applicable": 0,
                    "errors": 0,
                },
            )

            category["total"] += 1

            status_keys = {
                "Pass": "passed",
                "Fail": "failed",
                "Not Assessed": "not_assessed",
                "Not Applicable": "not_applicable",
                "Error": "errors",
            }

            category[
                status_keys[finding["status"]]
            ] += 1

            if finding["status"] == "Fail":
                severity_counts[finding["severity"]] += 1

    report["categories"] = dict(
        sorted(category_counts.items())
    )

    report["failed_severity_counts"] = {
        severity: severity_counts.get(severity, 0)
        for severity in (
            "Critical",
            "High",
            "Medium",
            "Low",
            "Informational",
        )
    }

    return report


def generate_scoped_html_report(
    result: ScopedAssessmentResult,
) -> str:
    """Render a self-contained scoped assessment dashboard."""

    environment = Environment(
        loader=PackageLoader(
            "adsentinel.reporting",
            "templates",
        ),
        autoescape=select_autoescape(
            enabled_extensions=("html", "xml"),
            default_for_string=True,
            default=True,
        ),
        undefined=StrictUndefined,
    )

    template = environment.get_template(
        "scoped_assessment.html"
    )

    return template.render(
        report=build_scoped_report_context(result)
    )


def export_scoped_html_report(
    result: ScopedAssessmentResult,
    output: str | Path,
) -> Path:
    """Export HTML without overwriting an existing report."""

    path = Path(output)

    if path.suffix.lower() != ".html":
        raise ValueError(
            "Scoped report output must use the .html extension."
        )

    content = generate_scoped_html_report(result)

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("x", encoding="utf-8") as handle:
        handle.write(content)

    return path
