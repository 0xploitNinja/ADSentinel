from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Status(StrEnum):
    PASS = "Pass"
    FAIL = "Fail"
    NOT_ASSESSED = "Not Assessed"
    NOT_APPLICABLE = "Not Applicable"
    ERROR = "Error"


class ComplianceReference(BaseModel):
    framework: str
    control_id: str
    description: str
    relationship: str = "supporting"
    source: str | None = None


class Finding(BaseModel):
    finding_id: str
    assessment_method: str = "configuration_review"
    evidence_reference: str | None = None
    title: str
    category: str
    severity: Severity
    status: Status
    description: str

    observed_value: Any = None
    expected_value: Any = None

    impact: str = ""
    remediation: str = ""
    verification: str = ""

    # Detailed evidence: list of affected objects (users, computers, groups, etc.)
    # Each entry is a dict with keys relevant to the finding type.
    evidence_details: list[dict[str, Any]] = Field(default_factory=list)

    compliance: list[ComplianceReference] = Field(
        default_factory=list
    )

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )


class AssessmentResult(BaseModel):
    compliance_summary: dict[str, Any] = Field(
        default_factory=dict
    )
    assessment_id: str
    domain: str
    findings: list[Finding] = Field(default_factory=list)

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    @property
    def total_checks(self) -> int:
        return len(self.findings)

    @property
    def passed_checks(self) -> int:
        return sum(
            finding.status == Status.PASS
            for finding in self.findings
        )

    @property
    def failed_checks(self) -> int:
        return sum(
            finding.status == Status.FAIL
            for finding in self.findings
        )

    @property
    def security_score(self) -> float | None:
        assessed = self.passed_checks + self.failed_checks

        if assessed == 0:
            return None

        return round(
            self.passed_checks / assessed * 100, 2
        )

    @property
    def assessed_checks(self) -> int:
        return self.passed_checks + self.failed_checks

    @property
    def applicable_checks(self) -> int:
        return sum(
            finding.status != Status.NOT_APPLICABLE
            for finding in self.findings
        )

    @property
    def assessment_completeness(self) -> float | None:
        applicable = self.applicable_checks

        if applicable == 0:
            return None

        return round(
            self.assessed_checks / applicable * 100,
            2,
        )

    @property
    def is_complete(self) -> bool:
        return (
            self.applicable_checks > 0
            and self.assessed_checks == self.applicable_checks
        )
