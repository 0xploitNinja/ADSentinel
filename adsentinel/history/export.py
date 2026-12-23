"""Export aggregate posture history as an operator-owned CSV."""

import csv
import os
from pathlib import Path

from adsentinel.history.models import HistoryError, Snapshot

FIELDS = (
    "snapshot_id", "profile", "recorded_at", "comparison_group", "scopes", "controllers",
    "total_controls",
    "applicable_controls", "assessed_controls", "passed", "failed", "not_assessed",
    "not_applicable", "errors", "pass_rate", "completeness", "evidence_conflicts",
    "unknown_sources", "unclassified_controls", "is_complete",
)


def export_history(snapshots: tuple[Snapshot, ...], path: Path) -> None:
    """Write a bounded, chronological export, refusing existing destinations."""
    if path.suffix.lower() != ".csv":
        raise HistoryError("History export requires a .csv destination.")
    if len(snapshots) > 100:
        raise HistoryError("History export is limited to 100 snapshots.")
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Exclusive creation protects existing reports and symbolic-link destinations.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            for snapshot in sorted(snapshots, key=lambda item: item.recorded_at):
                writer.writerow(snapshot.summary())
    except FileExistsError:
        raise HistoryError("History export already exists; overwrite refused.") from None
    except OSError:
        raise HistoryError("Unable to write history export.") from None
