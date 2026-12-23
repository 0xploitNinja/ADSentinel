from dataclasses import dataclass

from adsentinel.collectors.applicability_catalog import (
    build_default_applicability,
)
from adsentinel.collectors.applicability_filter import (
    apply_scope_applicability,
)
from adsentinel.collectors.assessment_aggregation import (
    AggregatedAssessment,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.control_applicability import (
    ControlApplicability,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
)
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.collectors.scoped_normalization import (
    ScopedNormalizationResult,
    normalize_scoped_collections,
)
from adsentinel.compliance.loader import (
    ComplianceCatalogError,
    load_default_catalog,
)
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine


@dataclass(frozen=True, slots=True)
class ScopedAssessmentResult:
    """Offline assessment results with normalization provenance."""

    normalization: ScopedNormalizationResult
    aggregation: AggregatedAssessment
    applicability_version: str
    unclassified_controls: tuple[str, ...]

    @property
    def domain(self) -> str:
        return self.aggregation.domain

    @property
    def is_complete(self) -> bool:
        return (
            self.aggregation.is_complete
            and not self.unclassified_controls
            and self.normalization.total_conflicts == 0
        )


def assess_scoped_collections(
    collections: tuple[ScopedCollection, ...],
    *,
    domain: str,
    baseline: SecurityBaseline | None = None,
    policy: ControlApplicability | None = None,
) -> ScopedAssessmentResult:
    """Assess independently scoped, supplied configuration evidence."""

    normalized = normalize_scoped_collections(
        collections,
        domain=domain,
    )

    engine = build_engine(baseline)

    inventory_result = engine.run(
        normalized.domain,
        {},
    )

    if any(
        finding.status == Status.ERROR
        for finding in inventory_result.findings
    ):
        raise CollectionError(
            "Assessment control inventory could not be established."
        )

    inventory = tuple(
        finding.finding_id
        for finding in inventory_result.findings
    )

    if not inventory or len(set(inventory)) != len(inventory):
        raise CollectionError(
            "Assessment control inventory is invalid."
        )

    try:
        if policy is None:
            active_policy = build_default_applicability(
                inventory
            )
        else:
            active_policy = (
                ControlApplicability.model_validate_json(
                    policy.model_dump_json()
                )
            )

        active_policy.validate_inventory(inventory)

        unclassified = active_policy.unclassified_controls(
            inventory
        )

    except ValueError:
        raise CollectionError(
            "Assessment applicability policy is invalid."
        ) from None

    try:
        compliance_mapper = ComplianceMapper(
            load_default_catalog()
        )

        compliance_mapper.validate_inventory(
            inventory_result
        )

    except (ComplianceCatalogError, ValueError):
        raise CollectionError(
            "Assessment compliance catalog is invalid."
        ) from None

    assessments = []

    for item in normalized.results:
        scope = EvidenceScope(
            scope_type=item.scope_type,
            domain=item.domain,
            controller_id=item.controller_id,
        )

        assessment = engine.run(
            item.domain,
            item.configuration.assessment_data(),
        )

        if any(
            finding.status == Status.ERROR
            for finding in assessment.findings
        ):
            raise CollectionError(
                "Scoped assessment contains errors requiring review."
            )

        actual_inventory = tuple(
            finding.finding_id
            for finding in assessment.findings
        )

        if (
            len(actual_inventory) != len(inventory)
            or set(actual_inventory) != set(inventory)
        ):
            raise CollectionError(
                "Scoped assessment control inventory has changed."
            )

        try:
            scoped = apply_scope_applicability(
                assessment,
                scope,
                active_policy,
            )
        except ValueError:
            raise CollectionError(
                "Scoped assessment applicability filtering failed."
            ) from None

        enriched = compliance_mapper.enrich(
            scoped.assessment
        )

        scoped = type(scoped)(
            scope=scoped.scope,
            assessment=enriched,
        )

        assessments.append(scoped)

    aggregation = AggregatedAssessment(
        domain=normalized.domain,
        assessments=tuple(assessments),
        unknown_collection_count=normalized.unknown_count,
    )

    return ScopedAssessmentResult(
        normalization=normalized,
        aggregation=aggregation,
        applicability_version=active_policy.policy_version,
        unclassified_controls=unclassified,
    )
