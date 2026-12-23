from pathlib import Path

from adsentinel.collectors.base import CollectionError, Collector
from adsentinel.collectors.integrity import fingerprint_evidence
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.windows_normalizer import normalize_windows_policy
from adsentinel.collectors.windows_parser import (
    SUPPORTED_FIELDS,
    parse_security_policy,
    read_security_policy,
)


class WindowsCollector(Collector):
    """Normalize authorized Windows security policy exports."""

    collector_id = "ADS-COL-WIN"
    name = "Windows Security Policy Collector"
    description = (
        "Processes supplied Windows security policy evidence."
    )

    def validate_source(self, source: Path) -> None:
        """Validate the supplied Windows policy evidence."""

        content = read_security_policy(source)
        parse_security_policy(content)

    def collect(
        self,
        source: Path,
        *,
        domain: str,
    ) -> CollectionResult:
        """Normalize Windows policy evidence with provenance."""

        content = read_security_policy(source)
        settings = parse_security_policy(content)

        if not settings:
            raise CollectionError(
                "No supported security policy settings found."
            )

        configuration = normalize_windows_policy(
            settings,
            domain=domain,
        )

        missing_fields = sorted(
            SUPPORTED_FIELDS.difference(settings)
        )

        limitations = [
            "Domain identity is supplied by the operator.",
            "Effective domain-wide policy is not independently verified.",
            "Fine-grained password policies are not assessed.",
        ]

        if missing_fields:
            limitations.append(
                "Missing policy settings: "
                + ", ".join(missing_fields)
            )

        evidence = EvidenceRecord(
            source=EvidenceSource.WINDOWS_EXPORT,
            collector_id=self.collector_id,
            description="Supplied Windows security policy export.",
            sha256=fingerprint_evidence(content),
            status=CollectionStatus.PARTIAL,
            limitations=limitations,
        )

        return CollectionResult(
            collector_id=self.collector_id,
            configuration=configuration,
            evidence=[evidence],
            warnings=limitations.copy(),
        )
