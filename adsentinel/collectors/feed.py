"""Refresh an assessment from a bounded, administrator-managed local evidence inbox."""

import os
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from adsentinel.collectors.access import AccessMode
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.configuration import CollectionMode
from adsentinel.collectors.manifest import CollectionManifest
from adsentinel.collectors.models import EvidenceSource

MAX_SOURCE_BYTES = 5 * 1024 * 1024
MAX_BATCH_BYTES = 64 * 1024 * 1024
EXTENSIONS = {
    EvidenceSource.WINDOWS_EXPORT: ".inf",
    EvidenceSource.LINUX_EXPORT: ".json",
}


@dataclass(frozen=True)
class FeedHealth:
    source_count: int
    oldest_file_age_seconds: int
    max_file_age_minutes: int

    def summary(self) -> dict:
        return {
            "status": "ready",
            "source_count": self.source_count,
            "oldest_file_age_seconds": self.oldest_file_age_seconds,
            "max_file_age_minutes": self.max_file_age_minutes,
            "freshness_basis": "local_file_modification_time",
            "origin_independently_verified": False,
            "network_collection": False,
        }


def _source_path(root: Path, relative: Path) -> Path:
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise CollectionError("Feed paths must be relative to the explicitly selected inbox.")
    candidate = root
    for part in relative.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise CollectionError("Feed inputs must not traverse symbolic links.")
    if not candidate.resolve(strict=True).is_relative_to(root):
        raise CollectionError("Feed input escaped its inbox.")
    return candidate


def _identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_source(path: Path) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    preliminary = path.lstat()
    if not stat.S_ISREG(preliminary.st_mode):
        raise CollectionError("Feed evidence must be a regular file.")
    with os.fdopen(os.open(path, flags), "rb") as handle:
        first = os.fstat(handle.fileno())
        if not stat.S_ISREG(first.st_mode) or _identity(first) != _identity(preliminary):
            raise CollectionError("Feed input changed while being opened.")
        if first.st_size > MAX_SOURCE_BYTES:
            raise CollectionError("Feed evidence exceeds the per-file size limit.")
        content = handle.read(MAX_SOURCE_BYTES + 1)
        if len(content) > MAX_SOURCE_BYTES:
            raise CollectionError("Feed evidence exceeds the per-file size limit.")
        last = os.fstat(handle.fileno())
    if _identity(first) != _identity(last) or _identity(first) != _identity(path.lstat()):
        raise CollectionError("Feed input changed during refresh.")
    if not content or len(content) != first.st_size:
        raise CollectionError("Feed evidence is empty or changed during refresh.")
    return content, first


@contextmanager
def staged_feed(
    manifest: CollectionManifest, *, inbox: Path, max_age_minutes: int,
) -> Iterator[tuple[CollectionManifest, FeedHealth]]:
    """Freeze one explicit batch locally before assessment. No network or discovery."""
    if type(max_age_minutes) is not int or not 1 <= max_age_minutes <= 10080:
        raise CollectionError("Feed maximum age must be between 1 and 10080 minutes.")
    config = manifest.configuration
    if config.mode != CollectionMode.OFFLINE or config.access_policy.mode != AccessMode.ADMINISTRATOR_EXPORT:
        raise CollectionError("Feed requires an offline administrator-export manifest.")
    try:
        config.access_policy.validate_security_requirements()
        if inbox.is_symlink():
            raise CollectionError("Feed inbox must not be a symbolic link.")
        root = inbox.resolve(strict=True)
        if not root.is_dir():
            raise CollectionError("Feed inbox must be a directory.")
        now = time.time()
        oldest = 0
        total_bytes = 0
        sources = []
        observed = []
        identities = set()
        with tempfile.TemporaryDirectory(prefix="adsentinel-feed-") as temporary:
            for index, evidence in enumerate(config.sources):
                extension = EXTENSIONS.get(evidence.source)
                if extension is None or evidence.path.suffix.lower() != extension:
                    raise CollectionError("Feed input has an unsupported evidence type.")
                path = _source_path(root, evidence.path)
                content, info = _read_source(path)
                identity = (info.st_dev, info.st_ino)
                if identity in identities:
                    raise CollectionError("Duplicate feed evidence file detected.")
                identities.add(identity)
                age = now - info.st_mtime
                if age < -1:
                    raise CollectionError("Feed evidence modification time is in the future.")
                if age > max_age_minutes * 60:
                    raise CollectionError("Feed contains stale evidence; refresh the administrator export.")
                oldest = max(oldest, int(age))
                total_bytes += len(content)
                if total_bytes > MAX_BATCH_BYTES:
                    raise CollectionError("Feed batch exceeds the aggregate size limit.")
                target = Path(temporary) / f"evidence-{index}{extension}"
                with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as handle:
                    handle.write(content)
                sources.append(evidence.model_copy(update={"path": target}))
                observed.append((path, _identity(info)))
            # Discard the whole batch if any source was replaced while staging.
            for path, identity in observed:
                if _identity(path.lstat()) != identity:
                    raise CollectionError("Feed input changed during refresh.")
            staged_config = config.model_copy(update={"sources": tuple(sources)})
            staged = manifest.model_copy(update={"configuration": staged_config})
            health = FeedHealth(len(sources), oldest, max_age_minutes)
            yield staged, health
    except (OSError, RuntimeError, ValueError):
        raise CollectionError("Unable to stage local feed evidence.") from None
