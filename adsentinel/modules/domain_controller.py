from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import DomainControllerBaseline
from adsentinel.core.evaluation import evaluate_boolean
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class DomainControllerAudit(AuditModule):
    module_id = "ADS-DC"
    name = "Domain Controller Hardening"
    category = "Domain Controller Security"
    description = "Reviews supplied domain controller security settings."

    def __init__(
        self,
        baseline: DomainControllerBaseline | None = None,
    ):
        self.baseline = baseline or DomainControllerBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("domain_controller", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-DC-001",
                "Security Patch Compliance",
                "security_patch_compliant",
                "Apply approved security updates within required timelines.",
            ),
            (
                "ADS-DC-002",
                "Endpoint Protection Enforcement",
                "endpoint_protection_enforced",
                "Maintain approved endpoint protection on domain controllers.",
            ),
            (
                "ADS-DC-003",
                "Host Firewall Enforcement",
                "host_firewall_enforced",
                "Enforce approved host firewall policies.",
            ),
            (
                "ADS-DC-004",
                "Administrative Access Restrictions",
                "administrative_access_restricted",
                "Restrict administrative access according to approved policies.",
            ),
            (
                "ADS-DC-005",
                "Backup and Recovery Governance",
                "backup_recovery_verified",
                "Maintain documented backups and periodically verify recovery.",
            ),
        ]

        findings = []

        for control_id, title, key, remediation in controls:
            observed = policy.get(key)
            expected = getattr(self.baseline, key)
            evidence = references.get(key)

            method = "configuration_review"

            if key == "backup_recovery_verified":
                method = "manual_attestation"

                status = evaluate_attestation(
                    observed,
                    evidence,
                    expected,
                )

                expected_value = True if expected else None

            else:
                status = evaluate_boolean(
                    observed,
                    expected,
                )

                expected_value = expected

            findings.append(
                Finding(
                    finding_id=control_id,
                    assessment_method=method,
                    evidence_reference=(
                        evidence if isinstance(evidence, str) else None
                    ),
                    title=title,
                    category=self.category,
                    severity=Severity.HIGH,
                    status=status,
                    description=(
                        f"Evaluates {title.lower()} against "
                        f"approved security requirements."
                    ),
                    observed_value=observed,
                    expected_value=expected_value,
                    impact=(
                        "Domain controller security baseline deviation."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved configuration records "
                        "and supporting documentation."
                    ),
                )
            )

        return findings
