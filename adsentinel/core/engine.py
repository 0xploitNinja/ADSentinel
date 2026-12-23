from typing import Any
from uuid import uuid4

from adsentinel.core.base import AuditModule
from adsentinel.core.models import (
    AssessmentResult,
    Finding,
    Severity,
    Status,
)


class AssessmentEngine:

    def __init__(self):
        self._modules: list[AuditModule] = []

    @property
    def modules(self) -> tuple[AuditModule, ...]:
        return tuple(self._modules)

    def register(self, module: AuditModule) -> None:
        if any(
            existing.module_id == module.module_id
            for existing in self._modules
        ):
            raise ValueError(
                f"Duplicate module: {module.module_id}"
            )

        self._modules.append(module)

    def run(
        self,
        domain: str,
        configuration: dict[str, Any],
    ) -> AssessmentResult:

        result = AssessmentResult(
            assessment_id=str(uuid4()),
            domain=domain,
        )

        for module in self._modules:
            try:
                findings = module.assess(configuration)
                result.findings.extend(findings)

            except Exception:  # noqa: BLE001
                result.findings.append(
                    Finding(
                        finding_id=f"{module.module_id}-ERROR",
                        title=f"{module.name} assessment error",
                        category=module.category,
                        severity=Severity.INFORMATIONAL,
                        status=Status.ERROR,
                        description=(
                            "The module could not complete "
                            "its assessment."
                        ),
                        remediation=(
                            "Validate the supplied configuration "
                            "and review the module."
                        ),
                    )
                )

        return result
