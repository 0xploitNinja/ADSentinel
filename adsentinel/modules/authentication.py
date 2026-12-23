from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import AuthenticationBaseline
from adsentinel.core.evaluation import evaluate_boolean
from adsentinel.core.models import Finding, Severity, Status


class AuthenticationAudit(AuditModule):
    module_id = "ADS-AUTH"
    name = "Authentication Hardening"
    category = "Authentication Security"
    description = "Evaluates supplied authentication policy settings."

    def __init__(
        self,
        baseline: AuthenticationBaseline | None = None,
    ):
        self.baseline = baseline or AuthenticationBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("authentication", {})

        controls = [
            (
                "ADS-AUTH-001",
                "LDAP Signing Enforcement",
                "ldap_signing_enforced",
                "Review LDAP signing against approved security requirements.",
            ),
            (
                "ADS-AUTH-002",
                "LDAP Channel Binding Policy",
                "ldap_channel_binding_enforced",
                "Review channel binding enforcement and compatibility.",
            ),
            (
                "ADS-AUTH-003",
                "NTLM Authentication Policy",
                "ntlm_restriction_policy_enabled",
                "Apply approved NTLM restrictions following compatibility review.",
            ),
            (
                "ADS-AUTH-004",
                "Kerberos Encryption Policy",
                "kerberos_modern_encryption_required",
                "Align Kerberos encryption with approved cryptographic standards.",
            ),
            (
                "ADS-AUTH-005",
                "SMB Signing Enforcement",
                "smb_signing_required",
                "Require SMB signing according to the approved baseline.",
            ),
            (
                "ADS-AUTH-006",
                "SMBv1 Protocol Restriction",
                "smbv1_enabled",
                "Disable SMBv1 following application compatibility review.",
            ),
        ]

        findings = []

        for control_id, title, key, remediation in controls:
            observed = policy.get(key)
            expected = getattr(self.baseline, key)

            status = evaluate_boolean(
                observed,
                expected,
            )

            findings.append(
                Finding(
                    finding_id=control_id,
                    assessment_method="configuration_review",
                    title=title,
                    category=self.category,
                    severity=Severity.HIGH,
                    status=status,
                    description=(
                        f"Evaluates {title.lower()} against "
                        f"the approved authentication baseline."
                    ),
                    observed_value=observed,
                    expected_value=expected,
                    impact=(
                        "Authentication security baseline deviation."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review effective policy settings using "
                        "approved administrative records."
                    ),
                )
            )

        return findings
