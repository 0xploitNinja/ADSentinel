"""Private local SQLite storage for append-only aggregate snapshot records."""

import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

from pydantic import ValidationError

from adsentinel.history.models import HistoryError, Snapshot

APPLICATION_ID = 0x41445332
SCHEMA_VERSION = 1
MAX_PAYLOAD = 8192


class SnapshotStore:
    def __init__(self, path: Path):
        self.path = Path(path)

    @contextmanager
    def _connect(self, *, write: bool):
        """Refuse unrelated files and use a read-only connection for history queries."""
        conn = None
        created = False
        try:
            if write:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                try:
                    fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    pass
                else:
                    os.close(fd)
                    created = True
            info = self.path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise HistoryError("History database must be a regular file, not a symbolic link.")
            if os.name == "posix" and info.st_mode & 0o077:
                raise HistoryError("History database permissions must restrict access to its owner.")
            if os.name == "posix" and info.st_uid != os.geteuid():
                raise HistoryError("History database must be owned by the current account.")
            uri = self.path.resolve(strict=True).as_uri() + ("?mode=rw" if write else "?mode=ro")
            conn = sqlite3.connect(uri, uri=True, timeout=5)
            conn.execute("PRAGMA trusted_schema=OFF")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            if created:
                conn.execute("""
                    CREATE TABLE snapshots (
                        snapshot_id TEXT PRIMARY KEY,
                        profile TEXT NOT NULL,
                        recorded_at TEXT NOT NULL,
                        payload TEXT NOT NULL CHECK(length(payload) <= 8192)
                    )
                """)
                conn.execute(
                    "CREATE INDEX snapshots_profile_time "
                    "ON snapshots(profile, recorded_at, snapshot_id)"
                )
                conn.execute(f"PRAGMA application_id={APPLICATION_ID}")
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            elif (
                conn.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                or conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION
            ):
                raise HistoryError("Not a supported ADSentinel history database.")
            yield conn
            if write:
                conn.commit()
        except (OSError, sqlite3.Error):
            if conn is not None:
                conn.rollback()
            raise HistoryError("Unable to access the local history database.") from None
        finally:
            if conn is not None:
                conn.close()

    @staticmethod
    def _decode(row: tuple[str, str, str, str]) -> Snapshot:
        snapshot_id, profile, recorded_at, payload = row
        if not isinstance(payload, str) or len(payload) > MAX_PAYLOAD:
            raise HistoryError("Invalid snapshot payload.")
        try:
            snapshot = Snapshot.model_validate_json(payload)
        except ValidationError:
            raise HistoryError("Invalid snapshot payload.") from None
        if (
            snapshot.snapshot_id != snapshot_id
            or snapshot.profile != profile
            or snapshot.recorded_at.isoformat() != recorded_at
        ):
            raise HistoryError("Snapshot index and payload disagree.")
        return snapshot

    def append(self, snapshot: Snapshot) -> None:
        """Write a new record without replacing an existing snapshot."""
        payload = snapshot.model_dump_json()
        # Revalidate even model_copy(update=...) instances, which bypass validators.
        if len(payload) > MAX_PAYLOAD:
            raise HistoryError("Invalid snapshot payload.")
        try:
            Snapshot.model_validate_json(payload)
        except ValidationError:
            raise HistoryError("Invalid snapshot payload.") from None
        with self._connect(write=True) as conn:
            conn.execute(
                "INSERT INTO snapshots(snapshot_id,profile,recorded_at,payload) VALUES (?,?,?,?)",
                (
                    snapshot.snapshot_id,
                    snapshot.profile,
                    snapshot.recorded_at.isoformat(),
                    payload,
                ),
            )

    def list(self, *, profile: str, limit: int = 20) -> tuple[Snapshot, ...]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise HistoryError("History list limit must be between 1 and 100.")
        with self._connect(write=False) as conn:
            records = conn.execute(
                "SELECT snapshot_id,profile,recorded_at,payload FROM snapshots "
                "WHERE profile=? ORDER BY recorded_at DESC,snapshot_id DESC LIMIT ?",
                (profile, limit),
            )
            return tuple(self._decode(row) for row in records)

    def get(self, snapshot_id: str) -> Snapshot:
        with self._connect(write=False) as conn:
            row = conn.execute(
                "SELECT snapshot_id,profile,recorded_at,payload FROM snapshots WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
            if row is None:
                raise HistoryError("Snapshot was not found.")
            return self._decode(row)
