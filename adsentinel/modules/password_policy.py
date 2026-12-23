from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import PasswordPolicyBaseline
from adsentinel.core.models import Finding, Severity, Status


class PasswordPolicyAudit(AuditModule):
    module_id = "ADS-PWD"
    name = "Password Policy Security"
    category = "Password Security"
    description = "Evaluates domain password policy compliance."

    def __init__(
        self,
        baseline: PasswordPolicyBaseline | None = None,
    ):
        self.baseline = baseline or PasswordPolicyBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("password_policy", {})
        expected = self.baseline.model_dump()

        controls = [
            (
                "ADS-PWD-001",
                "Minimum Password Length",
                "minimum_password_length",
                Severity.MEDIUM,
                "Enforce the approved minimum password length.",
            ),
            (
                "ADS-PWD-002",
                "Password History",
                "password_history_count",
                Severity.LOW,
                "Enforce the approved password history policy.",
            ),
            (
                "ADS-PWD-003",
                "Password Complexity",
                "complexity_enabled",
                Severity.MEDIUM,
                "Align password complexity with approved policy.",
            ),
            (
                "ADS-PWD-004",
                "Reversible Password Encryption",
                "reversible_encryption_enabled",
                Severity.HIGH,
                "Disable reversible encryption where required.",
            ),
        ]

        findings = []

        for control_id, title, key, severity, remediation in controls:
            observed = policy.get(key)
            required = expected[key]

            if observed is None:
                status = Status.NOT_ASSESSED

            elif type(observed) is not type(required):
                status = Status.ERROR

            elif isinstance(required, bool):
                status = (
                    Status.PASS
                    if observed == required
                    else Status.FAIL
                )

            else:
                status = (
                    Status.PASS
                    if observed >= required
                    else Status.FAIL
                )

            findings.append(
                Finding(
                    finding_id=control_id,
                    title=title,
                    category=self.category,
                    severity=severity,
                    status=status,
                    description=(
                        f"Evaluates {title.lower()} "
                        "against the configured baseline."
                    ),
                    observed_value=observed,
                    expected_value=required,
                    impact=(
                        "Deviation from approved password "
                        "security requirements."
                    ),
                    remediation=remediation,
                    verification=(
                        "Review the effective password policy "
                        "after remediation."
                    ),
                )
            )

        return findings
