import json
import os
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors import posture_cli
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.posture_profile import load_profile
from adsentinel.collectors.posture_scope import CertificateServicesScope, effective_baseline
from adsentinel.core.baseline import SecurityBaseline

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/expanded_assurance_configuration.json"
runner = CliRunner()
DOMAIN = "lab.example.com"
APPROVAL = "LAB-TEST-001"
CONTROL = "ca_inventory_documented"


@pytest.fixture
def local_profile(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    shutil.copyfile(FIXTURE, inbox / "config.json")
    manifest = json.loads((ROOT / "examples/posture_complete_manifest.json").read_text())
    manifest["configuration"]["sources"][0]["path"] = "config.json"
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    profile = {
        "profile": "lab", "domain": DOMAIN, "authorization_reference": APPROVAL,
        "source": {"kind": "local_manifest", "manifest": "manifest.json", "inbox": "inbox"},
        "database": "history.sqlite3", "output_directory": "runs",
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    return profile, path


def invoke(profile, *flags):
    data, path = profile
    path.write_text(json.dumps(data))
    return runner.invoke(app, ["posture", "-c", str(path), *flags])


def test_local_posture(local_profile):
    result = invoke(local_profile, "--require-complete", "--fail-on-findings")
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["ldaps_required"] is False
    assert summary["native_directory_enumeration"] is False
    assert summary["snapshot"]["completeness"] == 100
    assert summary["certificate_services_scope"]["status"] == "unknown"
    assert summary["certificate_services_scope"]["approved_exclusions"] == []
    methods = summary["coverage"]["methods"]
    assert methods["configuration_review"]["total"] == 23
    assert methods["manual_attestation"]["total"] == 127
    assert summary["coverage"]["independent_verification_claimed"] is False
    directory = Path(summary["report_directory"])
    assert {p.name for p in directory.iterdir()} == {
        "index.html", "assessment.html", "assessment.json", "remediation.json", "summary.json", "coverage.json",
    }
    if os.name == "posix":
        assert directory.stat().st_mode & 0o077 == 0
        assert all(path.stat().st_mode & 0o077 == 0 for path in directory.iterdir())


def test_posture_history(local_profile):
    first = json.loads(invoke(local_profile).output)
    second = json.loads(invoke(local_profile).output)
    assert first["comparison"] is None
    assert second["comparison"]["deltas"]["completeness_percentage_points"] == 0
    assert first["report_directory"] != second["report_directory"]


def test_profile_exclusion(local_profile):
    local_profile[0]["certificate_services_scope"] = {
        "status": "absent", "evidence_reference": "LAB-SCOPE-001", "excluded_controls": [CONTROL],
    }
    summary = json.loads(invoke(local_profile).output)
    assert summary["snapshot"]["not_applicable"] == 15
    assert summary["certificate_services_scope"]["approved_exclusions"] == [CONTROL]
    assert not summary["certificate_services_scope"]["independently_verified"]


def test_absent_without_exclusions_keeps_controls(local_profile):
    local_profile[0]["certificate_services_scope"] = {"status":"absent", "evidence_reference":"LAB-SCOPE-001"}
    summary = json.loads(invoke(local_profile).output)
    assert summary["snapshot"]["not_applicable"] == 14


@pytest.mark.parametrize("declaration", [
    {"status": "absent"},
    {"status": "present", "evidence_reference": "LAB", "excluded_controls": [CONTROL]},
    {"status": "unknown", "excluded_controls": [CONTROL]},
    {"status": "absent", "evidence_reference": "LAB", "excluded_controls": ["unknown"]},
    {"status": "absent", "evidence_reference": "LAB", "excluded_controls": [CONTROL, CONTROL]},
    {"status": "absent", "evidence_reference": " "},
])
def test_invalid_scope(declaration):
    with pytest.raises(ValidationError):
        CertificateServicesScope.model_validate_json(json.dumps(declaration))


def test_conflicting_applicability():
    a = CertificateServicesScope(status="present", evidence_reference="LAB")
    b = CertificateServicesScope(status="absent", evidence_reference="LAB")
    with pytest.raises(CollectionError):
        effective_baseline(SecurityBaseline(), a, b, accept_source_applicability=True)


def test_source_exclusion_not_automatically_trusted():
    source = CertificateServicesScope(status="absent", evidence_reference="LAB", excluded_controls=(CONTROL,))
    policy, info = effective_baseline(SecurityBaseline(), None, source, accept_source_applicability=False)
    assert getattr(policy.certificate_services, CONTROL)
    assert info["status"] == "unknown"


@pytest.mark.parametrize("key,value", [
    ("domain", "other.example.com"),
    ("authorization_reference", "OTHER"),
    ("unexpected", True),
    ("profile", "invalid profile"),
])
def test_invalid_profile(local_profile, key, value):
    local_profile[0][key] = value
    assert invoke(local_profile).exit_code == 2
    assert not (local_profile[1].parent / "history.sqlite3").exists()


def test_duplicate_keys(local_profile):
    path = local_profile[1]
    path.write_text('{"profile":"one","profile":"two"}')
    with pytest.raises(CollectionError):
        load_profile(path)


def test_stale_local_source(local_profile):
    path = local_profile[1].parent / "inbox/config.json"
    old = time.time() - 7200
    os.utime(path, (old, old))
    result = invoke(local_profile)
    assert result.exit_code == 2
    assert not (local_profile[1].parent / "history.sqlite3").exists()


def test_partial_evidence_preserved(local_profile):
    path = local_profile[1].parent / "inbox/config.json"
    path.write_text(json.dumps({"domain": DOMAIN}))
    result = invoke(local_profile, "--require-complete")
    assert result.exit_code == 3
    summary = json.loads(result.output)
    assert summary["snapshot"]["passed"] == 0
    assert summary["snapshot"]["not_assessed"] == 136


def test_failed_control_generates_worklist(local_profile):
    path = local_profile[1].parent / "inbox/config.json"
    content = json.loads(path.read_text())
    content["password_policy"]["minimum_password_length"] = 8
    path.write_text(json.dumps(content))
    result = invoke(local_profile, "--fail-on-findings")
    assert result.exit_code == 1
    directory = Path(json.loads(result.output)["report_directory"])
    worklist = json.loads((directory / "remediation.json").read_text())
    assert worklist["failed_controls"][0]["failed_instances"] == 1


def https_profile(local_profile, monkeypatch, *, source_scope=None):
    local_profile[0]["source"] = {"kind": "https_snapshot", "url": "https://posture.lab.example.com/snapshot"}
    payload = {
        "schema_version": "1.0", "observed_at": datetime.now(UTC).isoformat(),
        "configuration": json.loads(FIXTURE.read_text()),
    }
    if source_scope is not None:
        payload["certificate_services_scope"] = source_scope
    retrieve = MagicMock(return_value=json.dumps(payload).encode())
    monkeypatch.setattr(posture_cli, "download_posture", retrieve)
    return retrieve


def test_https_without_ldaps(local_profile, monkeypatch):
    retrieve = https_profile(local_profile, monkeypatch)
    result = invoke(local_profile)
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["ldaps_required"] is False
    assert summary["source"]["kind"] == "approved_https_posture_api"
    assert summary["snapshot"]["completeness"] == 100
    retrieve.assert_called_once()


@pytest.mark.parametrize("accept", [False, True])
def test_https_source_applicability(local_profile, monkeypatch, accept):
    https_profile(local_profile, monkeypatch, source_scope={
        "status": "absent", "evidence_reference": "LAB-SCOPE-001", "excluded_controls": [CONTROL],
    })
    local_profile[0]["accept_source_applicability"] = accept
    result = invoke(local_profile)
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["snapshot"]["not_applicable"] == (15 if accept else 14)
    assert summary["certificate_services_scope"]["source_declaration_accepted"] is accept


def test_https_unavailable(local_profile, monkeypatch):
    https_profile(local_profile, monkeypatch)
    monkeypatch.setattr(posture_cli, "download_posture", MagicMock(side_effect=CollectionError("Unavailable")))
    assert invoke(local_profile).exit_code == 2
    assert not (local_profile[1].parent / "history.sqlite3").exists()


def test_no_network_on_out_of_scope_posture_url(local_profile, monkeypatch):
    retrieve = https_profile(local_profile, monkeypatch)
    local_profile[0]["source"]["url"] = "https://elsewhere.example.org/"
    assert invoke(local_profile).exit_code == 2
    retrieve.assert_not_called()
