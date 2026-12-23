from abc import ABC, abstractmethod
from typing import Any

from adsentinel.core.models import Finding


class AuditModule(ABC):
    module_id: str
    name: str
    category: str
    description: str

    @abstractmethod
    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:
        """Assess supplied configuration data."""
        raise NotImplementedError
