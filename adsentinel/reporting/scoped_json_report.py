import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
)
from adsentinel.compliance.aggregation import (
    summarize_scoped_compliance,
)
from adsentinel.reporting.json_report import generate_json_report


def generate_scoped_json_report(
    result: ScopedAssessmentResult,
) -> dict:
    """Generate a report for independently assessed evidence scopes."""

    aggregation = result.aggregation
    normalization = result.normalization

    normalized_scopes = {
        item.scope_key: item
        for item in normalization.results
    }

    scopes = []

    for scoped in aggregation.assessments:
        normalized = normalized_scopes[scoped.scope_key]

        scope_report = {
            "scope": scoped.scope.model_dump(mode="json"),
            "assessment": generate_json_report(
                scoped.assessment
            ),
            "normalization": {
                "normalization_id": (
                    normalized.normalization.normalization_id
                ),
                "collection_ids": list(
                    normalized.collection_ids
                ),
                "provenance": [
                    {
                        "collection_id": item.collection_id,
                        "collector_id": item.collector_id,
                        "timestamp": item.timestamp.isoformat(),
                        "evidence": [
                            record.model_dump(mode="json")
                            for record in item.evidence
                        ],
                        "warnings": list(item.warnings),
                    }
                    for item in normalized.provenance
                ],
                "total_fields": (
                    normalized.normalization.total_fields
                ),
                "resolved_fields": normalized.resolved_count,
                "conflicting_fields": normalized.conflict_count,
                "unavailable_fields": normalized.unavailable_count,
                "observations": [
                    observation.model_dump(mode="json")
                    for observation
                    in normalized.normalization.observations
                ],
            },
        }

        scopes.append(scope_report)

    return {
        "report_version": "1.0",
        "report_type": "scoped_assessment",
        "report_id": str(uuid4()),
        "generated_at": datetime.now(UTC).isoformat(),
        "project_name": "ADSentinel",
        "author": "ADSentinel",
        "domain": result.domain,
        "assessment_mode": "offline",
        "applicability_version": result.applicability_version,
        "unclassified_controls": list(
            result.unclassified_controls
        ),
        "summary": {
            "assessment_scopes": aggregation.scope_count,
            "domain_controllers": aggregation.controller_count,
            "total_control_instances": aggregation.total_checks,
            "applicable_control_instances": (
                aggregation.applicable_checks
            ),
            "assessed_control_instances": (
                aggregation.assessed_checks
            ),
            "passed": aggregation.passed_checks,
            "failed": aggregation.failed_checks,
            "control_pass_rate": aggregation.control_pass_rate,
            "assessment_completeness": (
                aggregation.assessment_completeness
            ),
            "is_complete": result.is_complete,
            "status_counts": aggregation.status_counts,
            "evidence_conflicts": normalization.total_conflicts,
            "unknown_evidence_sources": (
                aggregation.unknown_collection_count
            ),
            "unclassified_control_count": len(
                result.unclassified_controls
            ),
        },
        "compliance_summary": summarize_scoped_compliance(
            aggregation
        ),
        "scopes": scopes,
        "unknown_collections": [
            {
                "scope": item.scope.model_dump(mode="json"),
                "collection_id": item.collection_id,
                "collector_id": item.collection.collector_id,
                "evidence": [
                    record.model_dump(mode="json")
                    for record in item.collection.evidence
                ],
                "warnings": item.collection.warnings,
            }
            for item in normalization.unknown_collections
        ],
        "limitations": [
            "Assessment covers supplied evidence and declared scopes only.",
            "Evidence authenticity is not independently verified.",
            "Controller inventory completeness is not independently verified.",
            "Retained evidence fingerprints identify imported content but do not independently establish authenticity.",
            "Applicability classifications remain subject to review.",
            "Compliance mappings are draft supporting references.",
            "Mapping coverage does not establish regulatory compliance.",
            "Framework-specific regulatory applicability is not independently verified.",
            "Assessment applicability reflects ADSentinel scope policy.",
        ],
    }


def export_scoped_json_report(
    result: ScopedAssessmentResult,
    output: str | Path,
) -> Path:
    """Export a scoped report without overwriting existing files."""

    path = Path(output)

    if path.suffix.lower() != ".json":
        raise ValueError(
            "Scoped report output must use the .json extension."
        )

    content = json.dumps(
        generate_scoped_json_report(result),
        indent=4,
        ensure_ascii=False,
        allow_nan=False,
    )

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("x", encoding="utf-8") as handle:
        handle.write(content)
        handle.write("\n")

    return path
