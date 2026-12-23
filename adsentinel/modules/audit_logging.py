from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import AuditLoggingBaseline
from adsentinel.core.evaluation import evaluate_boolean
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class AuditLoggingAudit(AuditModule):
    module_id = "ADS-LOG"
    name = "Audit and Logging Security"
    category = "Security Monitoring"
    description = "Reviews supplied audit and logging security settings."

    def __init__(
        self,
        baseline: AuditLoggingBaseline | None = None,
    ):
        self.baseline = baseline or AuditLoggingBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("audit_logging", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-LOG-001",
                "Advanced Audit Policy Enforcement",
                "advanced_audit_policy_enforced",
                Severity.HIGH,
                "Enforce approved advanced audit policy settings.",
            ),
            (
                "ADS-LOG-002",
                "Centralized Security Log Collection",
                "centralized_log_collection_enabled",
                Severity.HIGH,
                "Forward security logs to an approved central platform.",
            ),
            (
                "ADS-LOG-003",
                "Security Log Retention",
                "security_log_retention_days",
                Severity.MEDIUM,
                "Retain security logs according to approved requirements.",
            ),
            (
                "ADS-LOG-004",
                "Security Monitoring and Review",
                "security_monitoring_reviewed",
                Severity.HIGH,
                "Document periodic security monitoring and review activities.",
            ),
        ]

        findings = []

        for control_id, title, key, severity, remediation in controls:
            observed = policy.get(key)
            evidence = references.get(key)
            method = "configuration_review"

            if key == "security_log_retention_days":
                expected = (
                    self.baseline.minimum_security_log_retention_days
                )

                if observed is None:
                    status = Status.NOT_ASSESSED

                elif type(observed) is not int or observed < 0:
                    status = Status.ERROR

                elif observed >= expected:
                    status = Status.PASS

                else:
                    status = Status.FAIL

                expected_value = f"At least {expected} days"

            elif key == "security_monitoring_reviewed":
                method = "manual_attestation"
                required = self.baseline.security_monitoring_reviewed

                status = evaluate_attestation(
                    observed,
                    evidence,
                    required,
                )

                expected_value = True if required else None

            else:
                expected = getattr(self.baseline, key)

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
                    severity=severity,
                    status=status,
                    description=(
                        f"Evaluates {title.lower()} against "
                        "approved security requirements."
                    ),
                    observed_value=observed,
                    expected_value=expected_value,
                    impact=(
                        "Reduced security visibility, investigation "
                        "capability or audit traceability."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved audit policies, log collection "
                        "records, retention settings and supporting evidence."
                    ),
                )
            )

        return findings
