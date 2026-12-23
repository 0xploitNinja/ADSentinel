import json
from pathlib import Path

from adsentinel.core.models import AssessmentResult


def generate_json_report(
    result: AssessmentResult,
) -> dict:

    report = result.model_dump(mode="json")

    report["report_version"] = "1.0"

    report["summary"] = {
        "total_controls": result.total_checks,
        "passed": result.passed_checks,
        "failed": result.failed_checks,
        "control_pass_rate": result.security_score,
        "assessed_controls": (
            result.passed_checks + result.failed_checks
        ),
    }

    report["summary"].update({
        "applicable_controls": result.applicable_checks,
        "assessment_completeness": result.assessment_completeness,
        "is_complete": result.is_complete,
    })

    report["summary"]["status_counts"] = {
        status: sum(
            finding.status.value == status
            for finding in result.findings
        )
        for status in (
            "Pass",
            "Fail",
            "Not Assessed",
            "Not Applicable",
            "Error",
        )
    }

    report["summary"]["assessment_methods"] = {
        method: {
            "total": sum(
                f.assessment_method == method
                for f in result.findings
            ),
            "passed": sum(
                f.assessment_method == method
                and f.status.value == "Pass"
                for f in result.findings
            ),
            "failed": sum(
                f.assessment_method == method
                and f.status.value == "Fail"
                for f in result.findings
            ),
            "not_assessed": sum(
                f.assessment_method == method
                and f.status.value == "Not Assessed"
                for f in result.findings
            ),
        }
        for method in (
            "configuration_review",
            "manual_attestation",
        )
    }


    for method, statistics in report["summary"]["assessment_methods"].items():
        statistics["not_applicable"] = sum(
            finding.assessment_method == method
            and finding.status.value == "Not Applicable"
            for finding in result.findings
        )

        statistics["errors"] = sum(
            finding.assessment_method == method
            and finding.status.value == "Error"
            for finding in result.findings
        )

    return report


def export_json_report(
    result: AssessmentResult,
    output: str | Path,
) -> Path:

    path = Path(output)

    if path.suffix.lower() != ".json":
        raise ValueError(
            "Report output must use the .json extension."
        )

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("x", encoding="utf-8") as file:
        json.dump(
            generate_json_report(result),
            file,
            indent=4,
            ensure_ascii=False,
        )

    return path
