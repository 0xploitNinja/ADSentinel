"""Immutable, aggregate-only posture snapshots and comparison semantics."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Self
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from adsentinel import __version__
from adsentinel.collectors.assessment_orchestrator import ScopedAssessmentResult
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.models import Status

Count = Annotated[int, Field(ge=0, le=1_000_000)]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
SnapshotID = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
Profile = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")]


class HistoryError(ValueError):
    """History cannot be recorded, read or compared safely."""


class StatusTotals(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    passed: Count
    failed: Count
    not_assessed: Count
    not_applicable: Count
    errors: Count

    @property
    def total(self) -> int:
        return self.passed + self.failed + self.not_assessed + self.not_applicable + self.errors

    @property
    def applicable(self) -> int:
        return self.total - self.not_applicable

    @property
    def assessed(self) -> int:
        return self.passed + self.failed

    @property
    def pass_rate(self) -> float | None:
        return round(100 * self.passed / self.assessed, 2) if self.assessed else None

    @property
    def completeness(self) -> float | None:
        return round(100 * self.assessed / self.applicable, 2) if self.applicable else None


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    snapshot_id: SnapshotID
    profile: Profile
    recorded_at: AwareDatetime
    scope_fingerprint: Digest
    policy_fingerprint: Digest
    scopes: Count
    controllers: Count
    status: StatusTotals
    evidence_conflicts: Count
    unknown_sources: Count
    unclassified_controls: Count
    is_complete: bool

    @model_validator(mode="after")
    def validate_consistency(self) -> Self:
        if self.recorded_at.utcoffset() != UTC.utcoffset(self.recorded_at):
            raise ValueError("Snapshot timestamps must use UTC.")
        if self.controllers > self.scopes:
            raise ValueError("Controller count exceeds assessed scope count.")
        if not self.scopes and self.status.total:
            raise ValueError("Control instances require assessed scopes.")
        if self.is_complete and (
            not self.scopes
            or not self.status.applicable
            or self.status.assessed != self.status.applicable
            or self.evidence_conflicts
            or self.unknown_sources
            or self.unclassified_controls
        ):
            raise ValueError("Complete snapshot contains unassessed or unresolved evidence.")
        return self

    def summary(self) -> dict:
        """Export only aggregate metrics; no raw evidence or object identities."""
        return {
            "snapshot_id": self.snapshot_id,
            "profile": self.profile,
            "recorded_at": self.recorded_at.isoformat(),
            "comparison_group": _fingerprint([self.scope_fingerprint, self.policy_fingerprint]),
            "scopes": self.scopes,
            "controllers": self.controllers,
            "total_controls": self.status.total,
            "applicable_controls": self.status.applicable,
            "assessed_controls": self.status.assessed,
            **self.status.model_dump(),
            "pass_rate": self.status.pass_rate,
            "completeness": self.status.completeness,
            "evidence_conflicts": self.evidence_conflicts,
            "unknown_sources": self.unknown_sources,
            "unclassified_controls": self.unclassified_controls,
            "is_complete": self.is_complete,
        }


def _fingerprint(data: object) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_snapshot(
    result: ScopedAssessmentResult, *, profile: str, baseline: SecurityBaseline
) -> Snapshot:
    """Summarize a completed offline assessment, discarding its raw evidence."""
    aggregation = result.aggregation
    statuses = aggregation.status_counts
    # Digest declared identities, rather than retaining names or paths in history.
    scope_fingerprint = _fingerprint({
        "domain": result.domain.casefold(),
        "scopes": sorted(scoped.scope_key for scoped in aggregation.assessments),
    })
    inventory = sorted({
        finding.finding_id
        for scoped in aggregation.assessments
        for finding in scoped.assessment.findings
    })
    policy_fingerprint = _fingerprint({
        "assessment_version": __version__,
        "baseline": baseline.model_dump(mode="json"),
        "applicability": result.applicability_version,
        "catalog_versions": sorted({
            str(scoped.assessment.compliance_summary.get("catalog_version", ""))
            for scoped in aggregation.assessments
        }),
        "inventory": inventory,
    })
    return Snapshot(
        snapshot_id=uuid4().hex,
        profile=profile,
        recorded_at=datetime.now(UTC),
        scope_fingerprint=scope_fingerprint,
        policy_fingerprint=policy_fingerprint,
        scopes=aggregation.scope_count,
        controllers=aggregation.controller_count,
        status=StatusTotals(
            passed=statuses[Status.PASS.value],
            failed=statuses[Status.FAIL.value],
            not_assessed=statuses[Status.NOT_ASSESSED.value],
            not_applicable=statuses[Status.NOT_APPLICABLE.value],
            errors=statuses[Status.ERROR.value],
        ),
        evidence_conflicts=result.normalization.total_conflicts,
        unknown_sources=aggregation.unknown_collection_count,
        unclassified_controls=len(result.unclassified_controls),
        is_complete=result.is_complete,
    )


def compare_snapshots(before: Snapshot, after: Snapshot) -> dict:
    """Compare only like-for-like aggregates, never infer control-level transitions."""
    if before.snapshot_id == after.snapshot_id or before.recorded_at >= after.recorded_at:
        raise HistoryError("Comparison requires two distinct snapshots in chronological order.")
    if before.profile != after.profile:
        raise HistoryError("Snapshots belong to different profiles.")
    if before.scope_fingerprint != after.scope_fingerprint:
        raise HistoryError("Declared scope inventory changed; start a separate comparison period.")
    if before.policy_fingerprint != after.policy_fingerprint:
        raise HistoryError("Assessment policy or inventory changed; start a new comparison period.")
    previous, current = before.summary(), after.summary()
    counters = (
        "total_controls", "applicable_controls", "assessed_controls", "passed", "failed",
        "not_assessed", "not_applicable", "errors", "evidence_conflicts",
        "unknown_sources", "unclassified_controls",
    )
    deltas = {key: current[key] - previous[key] for key in counters}
    for key in ("pass_rate", "completeness"):
        deltas[f"{key}_percentage_points"] = (
            round(current[key] - previous[key], 2)
            if current[key] is not None and previous[key] is not None else None
        )
    cautions = [
        "Net aggregate changes are not proof of individual remediation or compliance.",
        "Results reflect supplied evidence only; its authenticity and freshness are not verified.",
    ]
    if not before.is_complete or not after.is_complete:
        cautions.append("At least one assessment is incomplete; interpret rate changes with caution.")
    if before.status.assessed != after.status.assessed:
        cautions.append("The assessed-control denominator changed.")
    if before.status.applicable != after.status.applicable:
        cautions.append("The applicable-control denominator changed.")
    return {"before": previous, "after": current, "deltas": deltas, "cautions": cautions}
