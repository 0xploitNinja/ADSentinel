import io
import json
import os
import socket
import ssl
import time
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors import live, live_cli
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.controller_identity import DomainControllerIdentity

DOMAIN = "lab.example.com"
CONTROLLER = "dc01.lab.example.com"
URL = "https://posture.lab.example.com/snapshot"
ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def envelope(*, configuration=None, date=None):
    return json.dumps({
        "schema_version": "1.0",
        "observed_at": (date or datetime.now(UTC)).isoformat(),
        "configuration": configuration if configuration is not None else {"domain": DOMAIN},
    }).encode()


@pytest.fixture
def identity():
    return DomainControllerIdentity(domain=DOMAIN, fqdn=CONTROLLER)


@pytest.fixture
def context():
    context = MagicMock()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@pytest.mark.parametrize("days,status", [(90, "Pass"), (15, "Warning")])
def test_verified_transport(monkeypatch, identity, context, days, status):
    tcp = MagicMock()
    connection = MagicMock()
    context.wrap_socket.return_value.__enter__.return_value = connection
    connection.version.return_value = "TLSv1.3"
    connection.getpeercert.return_value = {
        "notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 86400 * days)),
    }
    connect = MagicMock(return_value=tcp)
    monkeypatch.setattr(socket, "create_connection", connect)
    health = live.measure_ldaps(identity, context=context)
    assert health[0]["status"] == "Pass"
    assert health[1]["status"] == status
    connect.assert_called_once_with((CONTROLLER, 636), timeout=5)
    context.wrap_socket.assert_called_once_with(tcp.__enter__.return_value, server_hostname=CONTROLLER)
    connection.send.assert_not_called()
    connection.recv.assert_not_called()


def test_certificate_failure(monkeypatch, identity, context):
    monkeypatch.setattr(socket, "create_connection", MagicMock(side_effect=ssl.SSLCertVerificationError()))
    health = live.measure_ldaps(identity, context=context)
    assert health[0]["status"] == "Fail"
    assert health[1]["status"] == "Not Assessed"


def test_transport_unavailable(monkeypatch, identity, context):
    monkeypatch.setattr(socket, "create_connection", MagicMock(side_effect=TimeoutError()))
    health = live.measure_ldaps(identity, context=context)
    assert health[0]["status"] == "Unavailable"
    assert health[1]["status"] == "Not Assessed"


@pytest.mark.parametrize("prop,value", [
    ("check_hostname", False), ("verify_mode", ssl.CERT_NONE),
    ("minimum_version", ssl.TLSVersion.TLSv1),
])
def test_insecure_context_rejected(monkeypatch, identity, context, prop, value):
    setattr(context, prop, value)
    connect = MagicMock()
    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(CollectionError):
        live.measure_ldaps(identity, context=context)
    connect.assert_not_called()


@pytest.mark.parametrize("timeout", [0, 16, True])
def test_invalid_timeout(identity, context, timeout):
    with pytest.raises(CollectionError):
        live.measure_ldaps(identity, context=context, timeout=timeout)


@pytest.mark.parametrize("url", [
    "http://posture.lab.example.com/snapshot",
    "https://outside.example.com/snapshot",
    "https://posture.lab.example.com:8443/snapshot",
    "https://user:password@posture.lab.example.com/snapshot",
    "https://posture.lab.example.com/snapshot?token=secret",
    "https://posture.lab.example.com/snapshot#fragment",
    "ldap://dc01.lab.example.com/",
    "https://posture.lab.example.com/\n",
    "https://127.0.0.1/snapshot",
])
def test_unapproved_urls_rejected(url):
    with pytest.raises(CollectionError):
        live.validate_posture_url(url, domain=DOMAIN)


def test_approved_url():
    live.validate_posture_url(URL, domain=DOMAIN)


def test_schema_and_provenance():
    raw = envelope()
    collection, summary = live.parse_posture(raw, domain=DOMAIN)
    assert collection.configuration.domain == DOMAIN
    assert len(collection.evidence) == 1
    assert summary["status"] == "received"
    assert summary["manual_attestations_independently_verified"] is False


@pytest.mark.parametrize("data", [
    b'{"schema_version":"1.0","schema_version":"1.0"}',
    b"invalid",
    b"",
    envelope(configuration={"domain":"outside.example.com"}),
    envelope(configuration={"domain":DOMAIN,"users":[]}),
    envelope(date=datetime.now(UTC)-timedelta(hours=2)),
    envelope(date=datetime.now(UTC)+timedelta(hours=2)),
])
def test_reject_unsafe_or_stale_data(data):
    with pytest.raises(CollectionError):
        live.parse_posture(data, domain=DOMAIN)


def test_posture_download_one_get(monkeypatch, context):
    data = envelope()
    response = MagicMock()
    response.status = 200
    response.headers = Message()
    response.headers["Content-Type"] = "application/json"
    response.headers["Content-Length"] = str(len(data))
    response.read.return_value = data
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value = response
    monkeypatch.setattr(live, "build_opener", MagicMock(return_value=opener))
    monkeypatch.setenv("ADSENTINEL_POSTURE_TOKEN", "private-token")
    assert live.download_posture(
        URL, domain=DOMAIN, context=context, timeout=5, use_bearer_token=True,
    ) == data
    request = opener.open.call_args.args[0]
    assert request.get_method() == "GET"
    assert request.full_url == URL
    assert request.get_header("Authorization") == "Bearer private-token"
    opener.open.assert_called_once()
    response.read.assert_called_once_with(live.MAX_RESPONSE_BYTES + 1)


def test_missing_token(monkeypatch, context):
    monkeypatch.delenv("ADSENTINEL_POSTURE_TOKEN", raising=False)
    opener = MagicMock()
    monkeypatch.setattr(live, "build_opener", opener)
    with pytest.raises(CollectionError):
        live.download_posture(URL, domain=DOMAIN, context=context, timeout=5, use_bearer_token=True)
    opener.assert_not_called()


def test_redirect_rejected():
    from urllib.error import HTTPError
    from urllib.request import Request
    with pytest.raises(HTTPError):
        live.NoRedirect().redirect_request(Request(URL), io.BytesIO(), 302, "redirect", {}, URL + "/other")


@pytest.fixture
def arguments(tmp_path):
    return [
        "live", "--domain", DOMAIN, "--controller", CONTROLLER,
        "--authorization", "LAB-APPROVAL", "-o", str(tmp_path / "reports"),
        "--database", str(tmp_path / "history.sqlite3"),
    ]


@pytest.fixture
def mock_transport(monkeypatch):
    transport = [
        {"check": "ldaps_verified_transport", "status": "Pass", "detail": "verified", "recommendation": "Review"},
        {"check": "ldaps_certificate_renewal", "status": "Pass", "detail": "valid", "recommendation": "Renew"},
    ]
    monkeypatch.setattr(live_cli, "measure_ldaps", MagicMock(return_value=transport))


def test_live_without_posture(arguments, mock_transport):
    result = runner.invoke(app, arguments)
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["snapshot"]["total_controls"] == 150
    assert summary["snapshot"]["passed"] == 0
    assert summary["snapshot"]["not_assessed"] == 136
    assert summary["posture_source"]["status"] == "Not supplied"
    directory = Path(summary["report_directory"])
    assert {p.name for p in directory.iterdir()} == {
        "index.html", "assessment.html", "assessment.json", "summary.json", "remediation.json",
    }
    worklist = json.loads((directory/"remediation.json").read_text())
    assert worklist["failed_controls"] == []
    assert len(worklist["evidence_gaps"]) == 136
    if os.name == "posix":
        assert directory.stat().st_mode & 0o077 == 0
        assert all(p.stat().st_mode & 0o077 == 0 for p in directory.iterdir())


def test_complete_source_and_history(arguments, mock_transport, monkeypatch):
    data = json.loads((ROOT/"tests/fixtures/expanded_assurance_configuration.json").read_text())
    monkeypatch.setattr(live_cli, "download_posture", MagicMock(return_value=envelope(configuration=data)))
    first = runner.invoke(app, arguments + ["--posture-url", URL, "--require-complete"])
    assert first.exit_code == 0, first.output
    summary = json.loads(first.output)
    assert summary["snapshot"]["is_complete"] is True
    assert summary["snapshot"]["completeness"] == 100
    assert summary["posture_source"]["kind"] == "approved_https_posture_api"
    second = runner.invoke(app, arguments + ["--posture-url", URL, "--require-complete"])
    assert second.exit_code == 0, second.output
    comparison = json.loads(second.output)["comparison"]
    assert comparison["deltas"]["completeness_percentage_points"] == 0


def test_failed_source_remains_unassessed(arguments, mock_transport, monkeypatch):
    monkeypatch.setattr(live_cli, "download_posture", MagicMock(side_effect=CollectionError("Unavailable")))
    result = runner.invoke(app, arguments + ["--posture-url", URL])
    assert result.exit_code == 2
    summary = json.loads(result.output)
    assert summary["posture_source"]["status"] == "Unavailable"
    assert summary["snapshot"]["passed"] == 0


def test_require_complete(arguments, mock_transport):
    assert runner.invoke(app, arguments + ["--require-complete"]).exit_code == 3


def test_transport_failure_exit(arguments, monkeypatch):
    monkeypatch.setattr(live_cli, "measure_ldaps", MagicMock(return_value=[
        {"check":"ldaps_verified_transport", "status":"Fail", "detail":"unverified", "recommendation":"Review"},
    ]))
    result = runner.invoke(app, arguments + ["--fail-on-findings"])
    assert result.exit_code == 1
    assert json.loads(result.output)["snapshot"]["passed"] == 0


def test_wrong_controller_does_not_connect(arguments, monkeypatch):
    check = MagicMock()
    monkeypatch.setattr(live_cli, "measure_ldaps", check)
    arguments = arguments.copy()
    arguments[arguments.index(CONTROLLER)] = "outside.example.com"
    assert runner.invoke(app, arguments).exit_code == 2
    check.assert_not_called()


def test_unsafe_url_does_not_connect(arguments, monkeypatch):
    check = MagicMock()
    monkeypatch.setattr(live_cli, "measure_ldaps", check)
    assert runner.invoke(app, arguments + ["--posture-url", "https://other.example.com/"]).exit_code == 2
    check.assert_not_called()


def test_unavailable_transport_exit(arguments, monkeypatch):
    monkeypatch.setattr(live_cli, "measure_ldaps", MagicMock(return_value=[
        {"check":"ldaps_verified_transport", "status":"Unavailable", "detail":"no session", "recommendation":"Review"},
    ]))
    result = runner.invoke(app, arguments)
    assert result.exit_code == 2
    assert json.loads(result.output)["snapshot"]["passed"] == 0


def test_remediation_worklist_for_failure(arguments, mock_transport, monkeypatch):
    data = json.loads((ROOT/"tests/fixtures/expanded_assurance_configuration.json").read_text())
    data["password_policy"]["minimum_password_length"] = 8
    monkeypatch.setattr(live_cli, "download_posture", MagicMock(return_value=envelope(configuration=data)))
    result = runner.invoke(app, arguments + ["--posture-url", URL, "--fail-on-findings"])
    assert result.exit_code == 1
    summary = json.loads(result.output)
    worklist = json.loads((Path(summary["report_directory"]) / "remediation.json").read_text())
    assert worklist["failed_controls"]
    assert worklist["failed_controls"][0]["failed_instances"] == 1
    assert worklist["remediation_performed"] is False
