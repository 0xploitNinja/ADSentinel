"""Validated, explicit one-command assessment profiles for approved evidence sources."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.controller_identity import DomainControllerIdentity
from adsentinel.collectors.live import validate_posture_url
from adsentinel.collectors.posture_scope import CertificateServicesScope
from adsentinel.collectors.strict_json import decode_strict_json
from adsentinel.history.models import Profile

MAX_PROFILE_BYTES = 256 * 1024


class LocalManifestSource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    kind: Literal["local_manifest"]
    manifest: Path
    inbox: Path
    max_age_minutes: int = Field(default=60, ge=1, le=10080)


class HttpsSnapshotSource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    kind: Literal["https_snapshot"]
    url: str = Field(min_length=1, max_length=2048)
    ca_file: Path | None = None
    use_bearer_token: bool = False
    max_age_minutes: int = Field(default=60, ge=1, le=10080)
    timeout: int = Field(default=5, ge=1, le=15)


class PostureProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal["1.0"] = "1.0"
    profile: Profile
    domain: str = Field(min_length=1, max_length=253)
    authorization_reference: str = Field(min_length=1, max_length=200)
    source: Annotated[LocalManifestSource | HttpsSnapshotSource, Field(discriminator="kind")]
    baseline: Path | None = None
    certificate_services_scope: CertificateServicesScope | None = None
    accept_source_applicability: bool = False
    output_directory: Path = Path("private/posture-runs")
    database: Path = Path("private/posture-history.sqlite3")

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        # Reuse the same strict DNS validation as the single-controller live mode.
        DomainControllerIdentity.validate_dns_name(self.domain)
        if not self.authorization_reference.strip():
            raise ValueError("Profile authorization reference cannot be blank.")
        if isinstance(self.source, HttpsSnapshotSource):
            try:
                validate_posture_url(self.source.url, domain=self.domain)
            except CollectionError:
                raise ValueError("Profile requires an explicitly approved same-domain HTTPS API.") from None
        elif self.accept_source_applicability:
            raise ValueError("Source applicability is supported only by normalized HTTPS snapshots.")
        return self


def load_profile(path: Path) -> PostureProfile:
    if path.suffix.lower() != ".json":
        raise CollectionError("Posture profile must be a JSON file.")
    try:
        if not path.is_file():
            raise CollectionError("Posture profile must be a regular file.")
        with path.open("rb") as handle:
            data = handle.read(MAX_PROFILE_BYTES + 1)
        if len(data) > MAX_PROFILE_BYTES:
            raise CollectionError("Posture profile exceeds its size limit.")
        decode_strict_json(data)
        return PostureProfile.model_validate_json(data)
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise CollectionError("Invalid posture profile.") from None
