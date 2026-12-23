"""Assess explicit governance attestations against the expanded offline catalog."""
from typing import Any

from pydantic import BaseModel

from adsentinel.core.assurance_catalog import AssuranceGroup
from adsentinel.core.base import AuditModule
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Status


class AssuranceAudit(AuditModule):
    """Evaluate one assurance domain with explicit evidence references."""

    def __init__(self, group: AssuranceGroup, baseline: BaseModel):
        self.group = group
        self.module_id = group.module_id
        self.name = group.name
        self.category = group.name
        self.description = "Reviews authorized, supplied defensive governance attestations."
        self.baseline = baseline

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        policy = configuration.get(self.group.section, {})
        references = policy.get("evidence_references", {})
        findings = []
        for control in self.group.controls:
            observed = policy.get(control.field)
            evidence = references.get(control.field)
            required = getattr(self.baseline, control.field)
            status = evaluate_attestation(observed, evidence, required)
            findings.append(
                Finding(
                    finding_id=control.identifier,
                    title=control.title,
                    category=self.category,
                    severity=control.severity,
                    status=status,
                    assessment_method="manual_attestation",
                    evidence_reference=(
                        evidence if required and isinstance(evidence, str)
                        and evidence.strip() else None
                    ),
                    description=(
                        f"Reviews supplied documentation for {control.title.lower()}. "
                        "Implementation is not independently verified."
                    ),
                    observed_value=observed if required else None,
                    expected_value=True if required else None,
                    impact=(
                        "Documented assurance requirement is not satisfied."
                        if status == Status.FAIL else ""
                    ),
                    remediation=control.remediation if status == Status.FAIL else "",
                    verification=(
                        "Review the approved records and supporting evidence with the "
                        "accountable control owner."
                    ),
                )
            )
        return findings
