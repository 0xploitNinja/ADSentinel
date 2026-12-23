from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import AccessControlBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class AccessControlAudit(AuditModule):
    module_id = "ADS-ACL"
    name = "Access Control Governance"
    category = "Access Control Security"
    description = (
        "Reviews supplied directory permission governance evidence."
    )

    def __init__(
        self,
        baseline: AccessControlBaseline | None = None,
    ):
        self.baseline = baseline or AccessControlBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("access_control", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-ACL-001",
                "Directory Object Ownership Governance",
                "object_ownership_documented",
                Severity.HIGH,
                "Document approved directory object ownership.",
            ),
            (
                "ADS-ACL-002",
                "Permission Baseline Management",
                "permission_baseline_documented",
                Severity.HIGH,
                "Maintain approved directory permission baselines.",
            ),
            (
                "ADS-ACL-003",
                "Permission Change Authorization",
                "permission_changes_authorized",
                Severity.HIGH,
                "Require documented approval for permission changes.",
            ),
            (
                "ADS-ACL-004",
                "Permission Inheritance Governance",
                "permission_inheritance_reviewed",
                Severity.MEDIUM,
                "Maintain documented permission inheritance reviews.",
            ),
            (
                "ADS-ACL-005",
                "Sensitive Object Access Reviews",
                "sensitive_object_access_reviewed",
                Severity.HIGH,
                "Review access against approved business requirements.",
            ),
            (
                "ADS-ACL-006",
                "Organizational Unit Permission Governance",
                "ou_permissions_reviewed",
                Severity.HIGH,
                "Maintain approved organizational unit permission reviews.",
            ),
            (
                "ADS-ACL-007",
                "Administrative Permission Separation",
                "administrative_permissions_separated",
                Severity.HIGH,
                "Document separation of administrative responsibilities.",
            ),
            (
                "ADS-ACL-008",
                "Excessive Permission Remediation",
                "excessive_permissions_remediated",
                Severity.HIGH,
                "Remediate documented deviations from approved baselines.",
            ),
            (
                "ADS-ACL-009",
                "Permission Exception Management",
                "permission_exceptions_governed",
                Severity.MEDIUM,
                "Document, approve and periodically review exceptions.",
            ),
            (
                "ADS-ACL-010",
                "Permission Change Monitoring",
                "permission_changes_monitored",
                Severity.HIGH,
                "Maintain documented monitoring of permission changes.",
            ),
            (
                "ADS-ACL-011",
                "Access Revocation Verification",
                "permission_revocation_verified",
                Severity.HIGH,
                "Verify removal of permissions no longer authorized.",
            ),
            (
                "ADS-ACL-012",
                "Permission Baseline Revalidation",
                "permission_baseline_revalidated",
                Severity.MEDIUM,
                "Periodically revalidate approved permission baselines.",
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
                        evidence
                        if required
                        and isinstance(evidence, str)
                        and evidence.strip()
                        else None
                    ),
                    title=title,
                    category=self.category,
                    severity=severity,
                    status=status,
                    description=(
                        f"Reviews supplied governance evidence "
                        f"for {title.lower()}. "
                        "Effective permissions are not independently verified."
                    ),
                    observed_value=observed if required else None,
                    expected_value=True if required else None,
                    impact=(
                        "Directory permission governance "
                        "requirement not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review authorized permission records, "
                        "approved baselines and supporting evidence."
                    ),
                )
            )

        return findings
