from pathlib import Path

from adsentinel.collectors.base import CollectionError, Collector
from adsentinel.collectors.integrity import fingerprint_evidence
from adsentinel.collectors.linux_parser import (
    parse_linux_evidence,
    read_linux_evidence,
)
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)


class LinuxCollector(Collector):
    """Process authorized configuration evidence supplied from Linux."""

    collector_id = "ADS-COL-LNX"
    name = "Linux Configuration Evidence Collector"
    description = (
        "Processes supplied normalized AD configuration evidence."
    )

    def validate_source(self, source: Path) -> None:
        """Validate the supplied configuration evidence."""

        content = read_linux_evidence(source)
        parse_linux_evidence(content)

    def collect(
        self,
        source: Path,
        *,
        domain: str,
    ) -> CollectionResult:
        """Normalize supplied evidence and preserve provenance."""

        content = read_linux_evidence(source)
        configuration = parse_linux_evidence(content)

        if configuration.domain.casefold() != domain.casefold():
            raise CollectionError(
                "Evidence domain does not match assessment scope."
            )

        limitations = [
            "Configuration evidence is supplied by the operator.",
            "Evidence origin is not independently verified.",
            "Effective domain-wide policy is not independently verified.",
        ]

        evidence = EvidenceRecord(
            source=EvidenceSource.LINUX_EXPORT,
            collector_id=self.collector_id,
            description="Supplied normalized configuration evidence.",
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
