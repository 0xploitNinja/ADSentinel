from adsentinel.collectors.assessment_aggregation import (
    ScopedAssessment,
)
from adsentinel.collectors.control_applicability import (
    ApplicabilityStatus,
    ControlApplicability,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.core.models import (
    AssessmentResult,
    Status,
)


def apply_scope_applicability(
    assessment: AssessmentResult,
    scope: EvidenceScope,
    policy: ControlApplicability,
) -> ScopedAssessment:
    """Apply scope assignments to supplied assessment results."""

    if scope.scope_type == ScopeType.UNKNOWN:
        raise ValueError(
            "Unknown-scope evidence cannot produce an assessment."
        )

    if assessment.domain.casefold() != scope.domain.casefold():
        raise ValueError(
            "Assessment domain does not match evidence scope."
        )

    control_ids = tuple(
        finding.finding_id
        for finding in assessment.findings
    )

    if not control_ids:
        raise ValueError(
            "Assessment contains no security controls."
        )

    if any(
        finding.status == Status.ERROR
        for finding in assessment.findings
    ):
        raise ValueError(
            "Assessment contains errors requiring review."
        )

    validated_policy = ControlApplicability.model_validate_json(
        policy.model_dump_json()
    )

    validated_policy.validate_inventory(control_ids)

    filtered = assessment.model_copy(deep=True)

    for finding in filtered.findings:
        applicability = validated_policy.evaluate(
            finding.finding_id,
            scope.scope_type,
        )

        if applicability == ApplicabilityStatus.APPLICABLE:
            continue

        finding.observed_value = None
        finding.evidence_reference = None
        finding.impact = ""
        finding.remediation = ""
        finding.verification = ""

        if applicability == ApplicabilityStatus.NOT_APPLICABLE:
            finding.status = Status.NOT_APPLICABLE

            finding.description = (
                "Control is outside the declared assessment scope "
                "according to applicability policy "
                f"{validated_policy.policy_version}."
            )

        else:
            finding.status = Status.NOT_ASSESSED

            finding.description = (
                "Control applicability remains unclassified "
                "in applicability policy "
                f"{validated_policy.policy_version}."
            )

    return ScopedAssessment(
        scope=scope,
        assessment=filtered,
    )
