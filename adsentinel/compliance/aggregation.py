from collections import Counter, defaultdict

from adsentinel.collectors.assessment_aggregation import (
    AggregatedAssessment,
)
from adsentinel.core.models import Status


def summarize_scoped_compliance(
    aggregation: AggregatedAssessment,
) -> dict:
    """Summarize framework mappings across assessment scopes."""

    inventory = set()
    mapped_controls = set()
    catalog_versions = set()

    framework_controls = defaultdict(set)
    framework_references = defaultdict(set)
    framework_statuses = defaultdict(Counter)

    for scoped in aggregation.assessments:
        assessment = scoped.assessment

        version = assessment.compliance_summary.get(
            "catalog_version"
        )

        if version:
            catalog_versions.add(version)

        for finding in assessment.findings:
            identifier = finding.finding_id

            inventory.add(identifier)

            if finding.compliance:
                mapped_controls.add(identifier)

            frameworks = set()

            for reference in finding.compliance:
                framework = reference.framework

                frameworks.add(framework)

                framework_controls[framework].add(
                    identifier
                )

                framework_references[framework].add(
                    reference.control_id
                )

            for framework in frameworks:
                framework_statuses[framework][
                    finding.status.value
                ] += 1

    if len(catalog_versions) > 1:
        raise ValueError(
            "Inconsistent compliance catalog versions."
        )

    frameworks = {}

    for framework in sorted(framework_controls):
        statuses = {
            status.value: framework_statuses[
                framework
            ][status.value]
            for status in Status
        }

        total_instances = sum(statuses.values())

        applicable = (
            total_instances
            - statuses[Status.NOT_APPLICABLE.value]
        )

        passed = statuses[Status.PASS.value]
        failed = statuses[Status.FAIL.value]
        assessed = passed + failed

        unique_mapped = len(
            framework_controls[framework]
        )

        frameworks[framework] = {
            "unique_mapped_controls": unique_mapped,
            "unique_framework_references": len(
                framework_references[framework]
            ),
            "mapping_coverage": (
                round(
                    unique_mapped / len(inventory) * 100,
                    2,
                )
                if inventory else None
            ),
            "mapped_control_instances": total_instances,
            "applicable_control_instances": applicable,
            "assessed_control_instances": assessed,
            "status_counts": statuses,
            "control_pass_rate": (
                round(passed / assessed * 100, 2)
                if assessed else None
            ),
            "assessment_completeness": (
                round(assessed / applicable * 100, 2)
                if applicable else None
            ),
        }

    return {
        "catalog_version": next(
            iter(catalog_versions),
            None,
        ),
        "assessment_scopes": aggregation.scope_count,
        "unique_controls": len(inventory),
        "unique_mapped_controls": len(mapped_controls),
        "unique_unmapped_controls": (
            len(inventory) - len(mapped_controls)
        ),
        "mapping_coverage": (
            round(
                len(mapped_controls) / len(inventory) * 100,
                2,
            )
            if inventory else None
        ),
        "frameworks": frameworks,
        "interpretation": (
            "Supporting mappings and ADSentinel assessment "
            "results do not establish regulatory compliance."
        ),
    }
