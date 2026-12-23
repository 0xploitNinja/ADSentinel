from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import PrivilegedAccessBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class PrivilegedAccessAudit(AuditModule):
    module_id = "ADS-PRV"
    name = "Privileged Access Governance"
    category = "Privileged Access Security"
    description = "Evaluates documented privileged access controls."

    def __init__(
        self,
        baseline: PrivilegedAccessBaseline | None = None,
    ):
        self.baseline = baseline or PrivilegedAccessBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("privileged_access", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-PRV-001",
                "Privileged Access Authorization",
                "privileged_access_authorized",
                "Require documented approval for privileged access.",
            ),
            (
                "ADS-PRV-002",
                "Privileged Access Reviews",
                "privileged_access_reviewed",
                "Perform periodic privileged access reviews.",
            ),
            (
                "ADS-PRV-003",
                "Administrative Account Separation",
                "administrative_accounts_separated",
                "Maintain separate administrative and standard accounts.",
            ),
            (
                "ADS-PRV-004",
                "Least Privilege Governance",
                "least_privilege_reviewed",
                "Review administrative permissions against business needs.",
            ),
            (
                "ADS-PRV-005",
                "Emergency Access Governance",
                "emergency_access_governed",
                "Document and periodically review emergency access procedures.",
            ),
            (
                "ADS-PRV-006",
                "Privileged Session Monitoring",
                "privileged_sessions_monitored",
                "Implement approved privileged session monitoring controls.",
            ),
            (
                "ADS-PRV-007",
                "Privileged Access Revocation",
                "privileged_access_revoked",
                "Verify timely removal of unnecessary privileged access.",
            ),
        ]

        findings = []

        for control_id, title, key, remediation in controls:
            observed = policy.get(key)
            evidence = references.get(key)
            required = getattr(self.baseline, key)

            status = evaluate_attestation(
                observed,
                evidence,
                required,
            )

            findings.append(
                Finding(
                    finding_id=control_id,
                    assessment_method="manual_attestation",
                    evidence_reference=(
                        evidence if isinstance(evidence, str) else None
                    ),
                    title=title,
                    category=self.category,
                    severity=Severity.HIGH,
                    status=status,
                    description=(
                        f"Reviews supplied governance evidence "
                        f"for {title.lower()}."
                    ),
                    observed_value=observed,
                    expected_value=True if required else None,
                    impact=(
                        "Privileged access governance requirement "
                        "not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved access records, policies "
                        "and supporting evidence."
                    ),
                )
            )

        return findings
