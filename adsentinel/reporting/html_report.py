import base64
import hashlib
from collections import Counter
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from adsentinel.core.models import AssessmentResult
from adsentinel.reporting.json_report import generate_json_report


def build_report_context(result: AssessmentResult) -> dict:
    """Prepare assessment data for HTML rendering."""
    report = generate_json_report(result)

    categories = {}

    for finding in result.findings:
        category = categories.setdefault(
            finding.category,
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

        category[status_keys[finding.status.value]] += 1

    severity_counts = Counter(
        finding.severity.value
        for finding in result.findings
        if finding.status.value == "Fail"
    )

    report["categories"] = dict(sorted(categories.items()))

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

    report["project_name"] = "ADSentinel"

    return report


def _fmt_pct(value: float | None) -> str:
    """Format a percentage: 100.0 → '100%', 65.96 → '65.96%'."""
    if value is None:
        return "N/A"
    # Strip trailing .0 for clean whole numbers
    if value == int(value):
        return f"{int(value)}%"
    return f"{value}%"


def generate_html_report(result: AssessmentResult) -> str:
    """Render a self-contained HTML assessment report."""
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

    # Register helper functions for templates
    environment.globals["fmt_pct"] = _fmt_pct

    script, _, _ = environment.loader.get_source(
        environment,
        "filters.js",
    )

    script_hash = base64.b64encode(
        hashlib.sha256(script.encode("utf-8")).digest()
    ).decode("ascii")

    template = environment.get_template("assessment.html")

    return template.render(
        report=build_report_context(result),
        filter_script=script,
        filter_script_hash=script_hash,
    )


def export_html_report(
    result: AssessmentResult,
    output: str | Path,
) -> Path:
    """Export an HTML report without overwriting existing files."""
    path = Path(output)

    if path.suffix.lower() != ".html":
        raise ValueError(
            "Report output must use the .html extension."
        )

    content = generate_html_report(result)

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("x", encoding="utf-8") as file:
        file.write(content)

    return path
