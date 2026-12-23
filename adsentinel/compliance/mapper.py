from collections import Counter

from adsentinel.compliance.models import (
    ComplianceCatalog,
    ControlMapping,
)
from adsentinel.core.models import (
    AssessmentResult,
    ComplianceReference,
)


class ComplianceMapper:
    """Associate assessment controls with compliance references."""

    def __init__(self, catalog: ComplianceCatalog):
        self.catalog = catalog

    def get_references(
        self,
        finding_id: str,
    ) -> list[ControlMapping]:
        """Return references for a specific assessment control."""

        return list(
            self.catalog.mappings.get(finding_id, [])
        )

    def enrich(
        self,
        result: AssessmentResult,
    ) -> AssessmentResult:
        """Return an enriched copy of an assessment."""

        enriched = result.model_copy(deep=True)

        for finding in enriched.findings:
            references = self.get_references(
                finding.finding_id
            )

            existing = {
                (reference.framework, reference.control_id)
                for reference in finding.compliance
            }

            for reference in references:
                identifier = (
                    reference.framework.value,
                    reference.control_id,
                )

                if identifier in existing:
                    continue

                finding.compliance.append(
                    ComplianceReference(
                        framework=reference.framework.value,
                        control_id=reference.control_id,
                        description=reference.description,
                        relationship=reference.relationship.value,
                        source=reference.source,
                    )
                )

                existing.add(identifier)

        enriched.compliance_summary = self.summarize(result)

        return enriched

    def summarize(
        self,
        result: AssessmentResult,
    ) -> dict:
        """Summarize mapping coverage, not compliance status."""

        identifiers = {
            finding.finding_id
            for finding in result.findings
        }

        mapped = {
            identifier
            for identifier in identifiers
            if self.get_references(identifier)
        }

        frameworks = Counter()

        for identifier in mapped:
            references = self.get_references(identifier)

            for framework in {
                reference.framework.value
                for reference in references
            }:
                frameworks[framework] += 1

        total = len(identifiers)

        return {
            "catalog_version": self.catalog.catalog_version,
            "total_controls": total,
            "mapped_controls": len(mapped),
            "unmapped_controls": total - len(mapped),
            "mapping_coverage": (
                round(len(mapped) / total * 100, 2)
                if total else None
            ),
            "frameworks": dict(sorted(frameworks.items())),
        }

    def validate_inventory(
        self,
        result: AssessmentResult,
    ) -> None:
        """Reject catalog references to unknown assessment controls."""

        known = {
            finding.finding_id
            for finding in result.findings
        }

        unknown = set(self.catalog.mappings) - known

        if unknown:
            raise ValueError(
                "Unknown catalog control identifiers: "
                + ", ".join(sorted(unknown))
            )
