import json
from pathlib import Path

import pytest

from adsentinel.collectors.baseline_import import (
    BaselineImportError,
    load_baseline,
)
from adsentinel.collectors.file_import import load_configuration
from adsentinel.core.baseline import (
    AccountGovernanceBaseline,
    SecurityBaseline,
)
from adsentinel.core.models import Status
from adsentinel.core.registry import build_engine
from adsentinel.reporting.json_report import generate_json_report

FIXTURES = Path(__file__).parent / "fixtures"


def run_assessment(baseline=None):
    config = load_configuration(
        FIXTURES / "expanded_assurance_configuration.json"
    )

    return build_engine(baseline).run(
        config.domain,
        config.assessment_data(),
    )


def test_full_governance_assessment():
    result = run_assessment()

    assert result.total_checks == 150
    assert result.passed_checks == 149
    assert result.is_complete is True


def test_governance_method_classification():
    result = run_assessment()

    findings = [
        f for f in result.findings
        if f.assessment_method == "manual_attestation"
    ]

    assert len(findings) == 127
    assert all(f.evidence_reference for f in findings)


def test_governance_report_summary():
    report = generate_json_report(run_assessment())
    methods = report["summary"]["assessment_methods"]

    assert methods["configuration_review"]["total"] == 23
    assert methods["manual_attestation"]["total"] == 127
    assert methods["manual_attestation"]["passed"] == 127


def test_disabled_governance_requirement():
    baseline = SecurityBaseline(
        account_governance=AccountGovernanceBaseline(
            shared_accounts_governed=False
        )
    )

    result = run_assessment(baseline)

    finding = next(
        f for f in result.findings
        if f.finding_id == "ADS-ACC-007"
    )

    assert finding.status == Status.NOT_APPLICABLE
    assert result.applicable_checks == 148
    assert result.is_complete is True


def test_custom_governance_baseline(tmp_path):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "account_governance": {
            "shared_accounts_governed": False
        }
    }))

    baseline = load_baseline(path)

    assert baseline.account_governance.shared_accounts_governed is False


@pytest.mark.parametrize("value", ["false", 1, None])
def test_invalid_governance_baseline(tmp_path, value):
    path = tmp_path / "baseline.json"

    path.write_text(json.dumps({
        "account_governance": {
            "shared_accounts_governed": value
        }
    }))

    with pytest.raises(BaselineImportError):
        load_baseline(path)
