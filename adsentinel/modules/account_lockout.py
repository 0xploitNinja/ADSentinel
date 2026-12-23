from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import AccountLockoutBaseline
from adsentinel.core.models import Finding, Severity, Status


class AccountLockoutAudit(AuditModule):
    module_id = "ADS-LCK"
    name = "Account Lockout Policy"
    category = "Authentication Security"
    description = "Evaluates approved account lockout requirements."

    def __init__(
        self,
        baseline: AccountLockoutBaseline | None = None,
    ):
        self.baseline = baseline or AccountLockoutBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get(
            "account_lockout_policy", {}
        )

        controls = [
            (
                "ADS-LCK-001",
                "Account Lockout Threshold",
                "lockout_threshold",
                self.baseline.maximum_lockout_threshold,
                Severity.HIGH,
            ),
            (
                "ADS-LCK-002",
                "Account Lockout Duration",
                "lockout_duration_minutes",
                self.baseline.minimum_lockout_duration,
                Severity.MEDIUM,
            ),
            (
                "ADS-LCK-003",
                "Reset Lockout Counter",
                "reset_counter_minutes",
                self.baseline.minimum_reset_counter,
                Severity.MEDIUM,
            ),
        ]

        findings = []

        for control_id, title, key, required, severity in controls:
            observed = policy.get(key)

            if observed is None:
                status = Status.NOT_ASSESSED

            elif type(observed) is not int or observed < 0:
                status = Status.ERROR

            elif key == "lockout_threshold":
                status = (
                    Status.PASS
                    if 1 <= observed <= required
                    else Status.FAIL
                )

            elif key == "lockout_duration_minutes" and observed == 0:
                # Zero represents administrative unlock.
                status = Status.PASS

            else:
                status = (
                    Status.PASS
                    if observed >= required
                    else Status.FAIL
                )

            expected = (
                f"1-{required} attempts"
                if key == "lockout_threshold"
                else f"At least {required} minutes"
            )

            if key == "lockout_duration_minutes":
                expected += " or administrative unlock"

            findings.append(
                Finding(
                    finding_id=control_id,
                    title=title,
                    category=self.category,
                    severity=severity,
                    status=status,
                    description=(
                        f"Evaluates {title.lower()} "
                        "against the approved baseline."
                    ),
                    observed_value=observed,
                    expected_value=expected,
                    impact=(
                        "Authentication policy deviation."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        "Align the effective domain policy "
                        "with approved lockout requirements."
                        if status == Status.FAIL
                        else ""
                    ),
                    verification=(
                        "Review the effective domain "
                        "account lockout configuration."
                    ),
                )
            )

        return findings
