from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import PasswordAgeBaseline
from adsentinel.core.models import Finding, Severity, Status


class PasswordAgeAudit(AuditModule):
    module_id = "ADS-AGE"
    name = "Password Lifecycle Policy"
    category = "Password Security"
    description = "Evaluates password lifecycle requirements."

    def __init__(
        self,
        baseline: PasswordAgeBaseline | None = None,
    ):
        self.baseline = baseline or PasswordAgeBaseline()

    @staticmethod
    def valid_age(value: Any) -> bool:
        return type(value) is int and value >= 0

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("password_age_policy", {})

        minimum = policy.get("minimum_password_age_days")
        maximum = policy.get("maximum_password_age_days")

        required_min = self.baseline.minimum_password_age_days
        required_max = self.baseline.maximum_password_age_days

        if minimum is None:
            minimum_status = Status.NOT_ASSESSED
        elif not self.valid_age(minimum):
            minimum_status = Status.ERROR
        else:
            minimum_status = (
                Status.PASS
                if minimum >= required_min
                else Status.FAIL
            )

        if required_max is None:
            maximum_status = Status.NOT_APPLICABLE
        elif maximum is None:
            maximum_status = Status.NOT_ASSESSED
        elif not self.valid_age(maximum):
            maximum_status = Status.ERROR
        else:
            maximum_status = (
                Status.PASS
                if 0 < maximum <= required_max
                else Status.FAIL
            )

        if maximum == 0 and self.valid_age(maximum):
            consistency_status = Status.NOT_APPLICABLE
        elif minimum is None or maximum is None:
            consistency_status = Status.NOT_ASSESSED
        elif not (
            self.valid_age(minimum)
            and self.valid_age(maximum)
        ):
            consistency_status = Status.ERROR
        else:
            consistency_status = (
                Status.PASS
                if minimum < maximum
                else Status.FAIL
            )

        controls = [
            (
                "ADS-AGE-001",
                "Minimum Password Age",
                minimum,
                required_min,
                minimum_status,
            ),
            (
                "ADS-AGE-002",
                "Password Expiration Policy",
                maximum,
                required_max,
                maximum_status,
            ),
            (
                "ADS-AGE-003",
                "Password Age Consistency",
                {"minimum": minimum, "maximum": maximum},
                "Minimum age below maximum age",
                consistency_status,
            ),
        ]

        return [
            Finding(
                finding_id=control_id,
                title=title,
                category=self.category,
                severity=Severity.LOW,
                status=status,
                description=(
                    f"Evaluates {title.lower()} "
                    "against lifecycle requirements."
                ),
                observed_value=observed,
                expected_value=expected,
                impact=(
                    "Password lifecycle policy deviation."
                    if status == Status.FAIL
                    else ""
                ),
                remediation=(
                    "Align password lifecycle settings "
                    "with the approved security policy."
                    if status == Status.FAIL
                    else ""
                ),
                verification=(
                    "Review effective password age settings."
                ),
            )
            for control_id, title, observed, expected, status
            in controls
        ]
