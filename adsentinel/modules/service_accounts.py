from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import ServiceAccountBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class ServiceAccountAudit(AuditModule):
    module_id = "ADS-SVC"
    name = "Service Account Governance"
    category = "Service Account Security"
    description = "Evaluates documented service account controls."

    def __init__(
        self,
        baseline: ServiceAccountBaseline | None = None,
    ):
        self.baseline = baseline or ServiceAccountBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("service_accounts", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-SVC-001",
                "Service Account Ownership",
                "service_account_ownership_documented",
                Severity.MEDIUM,
                "Document service account ownership and purpose.",
            ),
            (
                "ADS-SVC-002",
                "Managed Service Account Adoption",
                "managed_service_accounts_adopted",
                Severity.HIGH,
                ("Adopt managed service accounts where supported "
                "and document approved exceptions."),
            ),
            (
                "ADS-SVC-003",
                "Service Account Credential Rotation",
                "credential_rotation_verified",
                Severity.HIGH,
                ("Verify automated or approved credential "
                "rotation procedures."),
            ),
            (
                "ADS-SVC-004",
                "Service Account Least Privilege",
                "service_account_least_privilege_reviewed",
                Severity.HIGH,
                ("Review service account permissions against "
                "documented application requirements."),
            ),
            (
                "ADS-SVC-005",
                "Service Account Lifecycle Reviews",
                "service_account_lifecycle_reviewed",
                Severity.MEDIUM,
                ("Perform periodic service account lifecycle "
                "reviews and retire unnecessary accounts."),
            ),
        ]

        findings = []

        for control_id, title, key, severity, remediation in controls:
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
                    severity=severity,
                    status=status,
                    description=(
                        f"Reviews supplied governance evidence "
                        f"for {title.lower()}."
                    ),
                    observed_value=observed,
                    expected_value=True if required else None,
                    impact=(
                        "Service account governance requirement "
                        "not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved service account records, "
                        "policies and supporting evidence."
                    ),
                )
            )

        return findings
