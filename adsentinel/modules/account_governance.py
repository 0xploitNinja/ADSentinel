from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import AccountGovernanceBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class AccountGovernanceAudit(AuditModule):
    module_id = "ADS-ACC"
    name = "Account Lifecycle Governance"
    category = "Account Security"
    description = "Evaluates documented account governance controls."

    def __init__(
        self,
        baseline: AccountGovernanceBaseline | None = None,
    ):
        self.baseline = baseline or AccountGovernanceBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("account_governance", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-ACC-001",
                "Account Ownership",
                "ownership_documented",
                Severity.MEDIUM,
                "Document account ownership and responsibility.",
            ),
            (
                "ADS-ACC-002",
                "Periodic Access Reviews",
                "access_reviews_performed",
                Severity.MEDIUM,
                "Perform and document periodic access reviews.",
            ),
            (
                "ADS-ACC-003",
                "Inactive Account Governance",
                "inactive_accounts_reviewed",
                Severity.MEDIUM,
                "Establish an inactive account review process.",
            ),
            (
                "ADS-ACC-004",
                "Employee Deprovisioning",
                "deprovisioning_verified",
                Severity.HIGH,
                "Verify timely account deprovisioning.",
            ),
            (
                "ADS-ACC-005",
                "Account Expiration Governance",
                "expiration_policy_documented",
                Severity.MEDIUM,
                "Document account expiration requirements.",
            ),
            (
                "ADS-ACC-006",
                "Password Policy Exceptions",
                "password_exceptions_reviewed",
                Severity.MEDIUM,
                "Review and approve password policy exceptions.",
            ),
            (
                "ADS-ACC-007",
                "Shared Account Governance",
                "shared_accounts_governed",
                Severity.MEDIUM,
                "Establish shared account governance requirements.",
            ),
            (
                "ADS-ACC-008",
                "Account Provisioning Approval",
                "provisioning_approved",
                Severity.MEDIUM,
                "Require documented account provisioning approval.",
            ),
        ]

        findings = []

        for control_id, title, key, severity, remediation in controls:
            observed = policy.get(key)
            evidence = references.get(key)
            required = getattr(self.baseline, key)

            status = evaluate_attestation(
                observed, evidence, required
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
                    severity=severity,
                    status=status,
                    description=(
                        f"Reviews supplied governance evidence "
                        f"for {title.lower()}."
                    ),
                    observed_value=observed,
                    expected_value=True if required else None,
                    impact=(
                        "Account governance requirement not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved documentation and supporting evidence."
                    ),
                )
            )

        return findings
