from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import GroupPolicyBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class GroupPolicyAudit(AuditModule):
    module_id = "ADS-GPO"
    name = "Group Policy Governance"
    category = "Group Policy Security"
    description = "Reviews documented Group Policy security controls."

    def __init__(
        self,
        baseline: GroupPolicyBaseline | None = None,
    ):
        self.baseline = baseline or GroupPolicyBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("group_policy", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-GPO-001",
                "Group Policy Change Authorization",
                "gpo_changes_authorized",
                Severity.HIGH,
                "Require documented approval for Group Policy changes.",
            ),
            (
                "ADS-GPO-002",
                "Group Policy Permission Reviews",
                "gpo_permissions_reviewed",
                Severity.HIGH,
                "Review Group Policy permissions against approved roles.",
            ),
            (
                "ADS-GPO-003",
                "Security Baseline Enforcement",
                "gpo_security_baseline_verified",
                Severity.HIGH,
                "Verify effective policies against approved security baselines.",
            ),
            (
                "ADS-GPO-004",
                "Group Policy Backup Governance",
                "gpo_backups_verified",
                Severity.MEDIUM,
                "Maintain approved Group Policy backups and recovery records.",
            ),
            (
                "ADS-GPO-005",
                "Group Policy Lifecycle Reviews",
                "gpo_lifecycle_reviewed",
                Severity.MEDIUM,
                "Periodically review and retire obsolete Group Policy objects.",
            ),
            (
                "ADS-GPO-006",
                "GPO Ownership Governance",
                "gpo_ownership_documented",
                Severity.HIGH,
                (
                    "Maintain documented ownership and accountability "
                    "for Group Policy objects."
                ),
            ),
            (
                "ADS-GPO-007",
                "Delegated Administration Governance",
                "gpo_delegation_governed",
                Severity.HIGH,
                (
                    "Maintain approved administrative delegation policies "
                    "and periodic governance reviews."
                ),
            ),
            (
                "ADS-GPO-008",
                "Policy Content Integrity",
                "gpo_content_integrity_verified",
                Severity.HIGH,
                (
                    "Maintain documented policy integrity verification "
                    "against approved configuration records."
                ),
            ),
            (
                "ADS-GPO-009",
                "GPO Link Authorization Review",
                "gpo_link_authorization_reviewed",
                Severity.HIGH,
                (
                    "Require documented authorization and periodic "
                    "review of policy assignments."
                ),
            ),
            (
                "ADS-GPO-010",
                "Policy Change Monitoring",
                "gpo_change_monitoring_verified",
                Severity.HIGH,
                (
                    "Maintain monitoring and documented review "
                    "of Group Policy changes."
                ),
            ),
            (
                "ADS-GPO-011",
                "Security Filtering Governance",
                "gpo_security_filtering_reviewed",
                Severity.MEDIUM,
                (
                    "Review policy filtering against approved "
                    "administrative requirements."
                ),
            ),
            (
                "ADS-GPO-012",
                "Policy Exception Management",
                "gpo_exceptions_governed",
                Severity.MEDIUM,
                (
                    "Document, approve and periodically review "
                    "Group Policy exceptions."
                ),
            ),
            (
                "ADS-GPO-013",
                "Policy Deployment Validation",
                "gpo_deployment_validated",
                Severity.HIGH,
                (
                    "Validate policy deployments against approved "
                    "change and acceptance criteria."
                ),
            ),
            (
                "ADS-GPO-014",
                "Policy Configuration Consistency",
                "gpo_configuration_consistency_verified",
                Severity.HIGH,
                (
                    "Maintain documented consistency reviews "
                    "against approved policy configurations."
                ),
            ),
            (
                "ADS-GPO-015",
                "GPO Recovery Testing",
                "gpo_recovery_tested",
                Severity.MEDIUM,
                (
                    "Periodically test and document Group Policy "
                    "recovery procedures."
                ),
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
                        f"for {title.lower()}."
                    ),
                    observed_value=observed if required else None,
                    expected_value=True if required else None,
                    impact=(
                        "Group Policy governance requirement not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved Group Policy records, "
                        "configuration reports and supporting evidence."
                    ),
                )
            )

        return findings
