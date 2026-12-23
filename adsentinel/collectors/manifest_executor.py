from adsentinel.collectors.access_guard import (
    validate_collection_access,
)
from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
    assess_scoped_collections,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.manifest import CollectionManifest
from adsentinel.collectors.models import EvidenceSource
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.collectors.windows import WindowsCollector
from adsentinel.core.baseline import SecurityBaseline


def execute_manifest(
    manifest: CollectionManifest,
    *,
    baseline: SecurityBaseline | None = None,
) -> ScopedAssessmentResult:
    """Assess explicitly supplied offline configuration evidence."""

    configuration = manifest.configuration

    adapters = {
        EvidenceSource.WINDOWS_EXPORT: WindowsCollector,
        EvidenceSource.LINUX_EXPORT: LinuxCollector,
    }

    for evidence in configuration.sources:
        if evidence.source not in adapters:
            raise CollectionError(
                "Manifest contains an unsupported evidence source."
            )

    validated_paths = validate_collection_access(
        configuration
    )

    domain = configuration.scope.domain

    scoped_collections = []

    for evidence, scope, path in zip(
        configuration.sources,
        manifest.evidence_scopes,
        validated_paths,
        strict=True,
    ):
        collector_class = adapters[evidence.source]

        collector = collector_class()

        collection = collector.collect(
            path,
            domain=domain,
        )

        scoped_collections.append(
            ScopedCollection(
                scope=scope,
                collection=collection,
            )
        )

    return assess_scoped_collections(
        tuple(scoped_collections),
        domain=domain,
        baseline=baseline,
    )
