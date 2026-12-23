from abc import ABC, abstractmethod
from pathlib import Path

from adsentinel.collectors.models import CollectionResult


class CollectionError(Exception):
    """Raised when configuration evidence cannot be collected."""


class Collector(ABC):
    """Base interface for authorized configuration evidence collectors."""

    collector_id: str
    name: str
    description: str

    @abstractmethod
    def collect(
        self,
        source: Path,
        *,
        domain: str,
    ) -> CollectionResult:
        """Normalize authorized configuration evidence.

        Preserve evidence provenance and collection limitations.

        Implementations must not modify the assessed environment.

        Missing or unavailable evidence must remain unassessed.
        """
        raise NotImplementedError

    @abstractmethod
    def validate_source(
        self,
        source: Path,
    ) -> None:
        """Validate the supplied evidence source.

        Raise CollectionError if the source is invalid
        or unsupported.
        """
        raise NotImplementedError
