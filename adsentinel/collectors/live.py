"""Bounded, read-only transport health and optional approved HTTPS posture input."""

import hashlib
import os
import re
import socket
import ssl
import time
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from typing import Literal
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from pydantic import AwareDatetime, BaseModel, ConfigDict

from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.controller_identity import DomainControllerIdentity
from adsentinel.collectors.models import (
    CollectionResult,
    CollectionStatus,
    EvidenceRecord,
    EvidenceSource,
)
from adsentinel.collectors.posture_scope import CertificateServicesScope
from adsentinel.collectors.strict_json import decode_strict_json
from adsentinel.core.configuration import DomainConfiguration

LDAPS_PORT = 636
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
COLLECTOR_ID = "ADS-COL-POSTURE-API"


def tls_context(ca_file: Path | None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file is not None else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _check(name: str, status: str, detail: str, recommendation: str) -> dict:
    return {"check": name, "status": status, "detail": detail, "recommendation": recommendation}


def measure_ldaps(
    identity: DomainControllerIdentity, *, context: ssl.SSLContext, timeout: int = 5,
) -> list[dict]:
    """Perform a single verified TLS handshake, without sending LDAP messages."""
    if type(timeout) is not int or not 1 <= timeout <= 15:
        raise CollectionError("TLS timeout must be between 1 and 15 seconds.")
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise CollectionError("TLS verification is required.")
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise CollectionError("TLS 1.2 or higher is required.")
    try:
        with (
            socket.create_connection((identity.fqdn, LDAPS_PORT), timeout=timeout) as tcp,
            context.wrap_socket(tcp, server_hostname=identity.fqdn) as connection,
        ):
            certificate = connection.getpeercert()
            protocol = connection.version()
            expires = ssl.cert_time_to_seconds(certificate["notAfter"])
    except ssl.SSLCertVerificationError:
        transport = _check(
            "ldaps_verified_transport", "Fail", "Presented TLS certificate could not be verified.",
            "Review the certificate validity, hostname and approved enterprise trust chain.",
        )
    except (OSError, ValueError, KeyError):
        transport = _check(
            "ldaps_verified_transport", "Unavailable", "Verified TLS session could not be established.",
            "Review the declared endpoint, availability, and authorized trust configuration.",
        )
    else:
        days = int((expires - time.time()) // 86400)
        return [
            _check(
                "ldaps_verified_transport", "Pass",
                f"TLS certificate and hostname verified; negotiated {protocol}.",
                "Maintain approved certificate and transport configuration.",
            ),
            _check(
                "ldaps_certificate_renewal", "Warning" if days < 30 else "Pass",
                f"Certificate validity remaining: {max(0, days)} full days.",
                "Review certificate renewal and expiration monitoring.",
            ),
        ]
    return [
        transport,
        _check("ldaps_certificate_renewal", "Not Assessed",
               "Certificate availability and trust were not established.",
               "Restore verified transport before assessing renewal."),
    ]


class ApprovedPostureEnvelope(BaseModel):
    """A bounded normalized posture snapshot produced by an approved administrative service."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal["1.0"]
    observed_at: AwareDatetime
    configuration: DomainConfiguration
    certificate_services_scope: CertificateServicesScope | None = None


def validate_posture_url(url: str, *, domain: str) -> None:
    """Require one named, same-domain HTTPS service, not a discovery target."""
    if len(url) > 2048 or any(ord(char) < 33 or ord(char) > 126 for char in url):
        raise CollectionError("Invalid approved posture API URL.")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise CollectionError("Invalid approved posture API URL.") from None
    if (
        parsed.scheme != "https" or not host
        or not host.endswith("." + domain.lower())
        or not re.fullmatch(r"[a-z0-9.-]+", host)
        or parsed.username is not None or parsed.password is not None
        or parsed.query or parsed.fragment or port not in (None, 443)
        or not parsed.path.startswith("/") or "\\" in url
    ):
        raise CollectionError("Use one approved same-domain HTTPS API URL without credentials or query parameters.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "Redirects are disabled.", headers, fp)


def download_posture(
    url: str, *, domain: str, context: ssl.SSLContext, timeout: int,
    use_bearer_token: bool = False,
) -> bytes:
    validate_posture_url(url, domain=domain)
    if type(timeout) is not int or not 1 <= timeout <= 15:
        raise CollectionError("Posture API timeout must be between 1 and 15 seconds.")
    if (
        context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname
        or context.minimum_version < ssl.TLSVersion.TLSv1_2
    ):
        raise CollectionError("Verified TLS 1.2 or higher is required.")
    headers = {"Accept": "application/json", "Cache-Control": "no-cache"}
    if use_bearer_token:
        token = os.environ.get("ADSENTINEL_POSTURE_TOKEN", "")
        if not token or len(token) > 2048 or any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise CollectionError("A valid ephemeral posture API token is required.")
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers, method="GET")
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise CollectionError("Approved API did not return a JSON snapshot.")
            length = response.headers.get("Content-Length")
            if length is not None and not 0 < int(length) <= MAX_RESPONSE_BYTES:
                raise CollectionError("Approved API response exceeds permitted size.")
            data = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise CollectionError("Unable to read the approved HTTPS posture API.") from None
    except (URLError, OSError, ValueError, HTTPException):
        raise CollectionError("Unable to read the approved HTTPS posture API.") from None
    if not data or len(data) > MAX_RESPONSE_BYTES:
        raise CollectionError("Approved API response exceeds permitted size or is empty.")
    return data


def parse_posture(
    data: bytes, *, domain: str, max_age_minutes: int = 60,
) -> tuple[CollectionResult, dict]:
    """Validate a supplied aggregate configuration, not directory object inventories."""
    if type(max_age_minutes) is not int or not 1 <= max_age_minutes <= 10080:
        raise CollectionError("Posture API maximum age must be between 1 and 10080 minutes.")
    if not data or len(data) > MAX_RESPONSE_BYTES:
        raise CollectionError("Approved API response exceeds permitted size or is empty.")
    try:
        decode_strict_json(data)
        envelope = ApprovedPostureEnvelope.model_validate_json(data)
    except (ValueError, UnicodeError, RecursionError):
        raise CollectionError("Approved API did not return a valid normalized posture snapshot.") from None
    if envelope.configuration.domain.casefold() != domain.casefold():
        raise CollectionError("Approved API returned a different domain.")
    age = (datetime.now(UTC) - envelope.observed_at).total_seconds()
    if age < -60 or age > max_age_minutes * 60:
        raise CollectionError("Approved API observation timestamp is stale or in the future.")
    # The API timestamp and declared attestations are source assertions, not proof.
    digest = hashlib.sha256(data).hexdigest()
    limitations = [
        "Only normalized configuration values supplied by the approved API were assessed.",
        "The API observation time and manual attestations are source assertions.",
        "Directory objects, privilege relationships and properties were not enumerated.",
    ]
    result = CollectionResult(
        collector_id=COLLECTOR_ID,
        configuration=envelope.configuration,
        evidence=[EvidenceRecord(
            source=EvidenceSource.OFFLINE_JSON, collector_id=COLLECTOR_ID,
            description="Normalized snapshot from an explicitly approved HTTPS posture API.",
            sha256=digest, status=CollectionStatus.PARTIAL, limitations=limitations,
        )],
        warnings=limitations,
    )
    return result, {
        "kind": "approved_https_posture_api", "status": "received",
        "observed_at": envelope.observed_at.isoformat(),
        "source_asserted_age_seconds": max(0, int(age)),
        "payload_sha256": digest, "manual_attestations_independently_verified": False,
        "certificate_services_scope": (
            envelope.certificate_services_scope.model_dump(mode="json")
            if envelope.certificate_services_scope is not None else None
        ),
    }


def absent_posture(domain: str) -> CollectionResult:
    """Represent a run with no supplied normalized AD facts; no controls are inferred."""
    return CollectionResult(
        collector_id=COLLECTOR_ID, configuration=DomainConfiguration(domain=domain),
        evidence=[EvidenceRecord(
            source=EvidenceSource.OFFLINE_JSON, collector_id=COLLECTOR_ID,
            description="No normalized posture evidence supplied.",
            status=CollectionStatus.PARTIAL,
            limitations=["Transport health does not establish AD policy compliance."],
        )],
        warnings=["No normalized posture evidence supplied."],
    )
