import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.file_import import load_configuration
from adsentinel.compliance.loader import load_default_catalog
from adsentinel.compliance.mapper import ComplianceMapper
from adsentinel.compliance.models import ComplianceCatalog
from adsentinel.core.registry import build_engine
from adsentinel.reporting.html_report import generate_html_report
from adsentinel.reporting.json_report import generate_json_report

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "audit_logging_configuration.json"
)

runner = CliRunner()


@pytest.fixture
def assessment():
    config = load_configuration(FIXTURE)

    return build_engine().run(
        config.domain,
        config.assessment_data(),
    )


@pytest.fixture
def mapper():
    return ComplianceMapper(load_default_catalog())


@pytest.fixture
def enriched(mapper, assessment):
    return mapper.enrich(assessment)


def test_catalog_inventory(mapper, assessment):
    mapper.validate_inventory(assessment)


def test_catalog_control_count(mapper):
    assert len(mapper.catalog.mappings) == 150


def test_all_controls_mapped(enriched):
    from adsentinel.core.assurance_catalog import ASSURANCE_IDS

    assert all(f.compliance for f in enriched.findings)
    assert sum(bool(f.compliance) for f in enriched.findings) == 150
    assert all(
        "NIST SP 800-53 Rev. 5" in {ref.framework for ref in f.compliance}
        for f in enriched.findings if f.finding_id in ASSURANCE_IDS
    )


def test_mapping_coverage(enriched):
    summary = enriched.compliance_summary

    assert summary["mapped_controls"] == 150
    assert summary["unmapped_controls"] == 0
    assert summary["mapping_coverage"] == 100.0


def test_framework_coverage(enriched):
    frameworks = enriched.compliance_summary["frameworks"]

    assert frameworks["NIST SP 800-53 Rev. 5"] == 150


def test_relationship_metadata(enriched):
    for finding in enriched.findings:
        for reference in finding.compliance:
            assert reference.relationship == "supporting"


def test_source_metadata(enriched):
    for finding in enriched.findings:
        for reference in finding.compliance:
            expected_sources = {
                "NIST SP 800-53 Rev. 5": "https://csrc.nist.gov/",
                "ISO/IEC 27001:2022": "https://www.iso.org/",
                "PCI DSS v4.0.1": "https://www.pcisecuritystandards.org/",
                "SOC 2 Type II": "https://us.aicpa.org/",
            }

            assert reference.framework in expected_sources
            assert reference.source is not None
            assert reference.source.startswith(
                expected_sources[reference.framework]
            )


def test_assessment_metrics_unchanged(
    assessment,
    enriched,
):
    assert enriched.total_checks == assessment.total_checks
    assert enriched.passed_checks == assessment.passed_checks
    assert enriched.failed_checks == assessment.failed_checks
    assert enriched.security_score == assessment.security_score
    assert (
        enriched.assessment_completeness
        == assessment.assessment_completeness
    )


def test_assessment_statuses_unchanged(
    assessment,
    enriched,
):
    assert [
        finding.status for finding in enriched.findings
    ] == [
        finding.status for finding in assessment.findings
    ]


def test_unknown_catalog_control(mapper, assessment):
    data = mapper.catalog.model_dump(mode="json")

    data["mappings"]["ADS-UNKNOWN-001"] = []

    invalid_mapper = ComplianceMapper(
        ComplianceCatalog.model_validate(data)
    )

    with pytest.raises(ValueError):
        invalid_mapper.validate_inventory(assessment)


def test_json_compliance_summary(enriched):
    report = generate_json_report(enriched)

    assert (
        report["compliance_summary"]["mapping_coverage"]
        == 100.0
    )


def test_json_reference_metadata(enriched):
    report = generate_json_report(enriched)

    reference = report["findings"][0]["compliance"][0]

    assert reference["relationship"] == "supporting"
    assert reference["source"]


def test_html_compliance_summary(enriched):
    html = generate_html_report(enriched)

    assert "Compliance Mapping Summary" in html
    assert "NIST SP 800-53 Rev. 5" in html
    assert "ISO/IEC 27001:2022" in html
    assert "PCI DSS v4.0.1" in html
    assert "1.0.0-draft" in html


def test_html_compliance_disclaimer(enriched):
    html = generate_html_report(enriched)

    assert "Mapping coverage does not establish compliance" in html


def test_html_reference_metadata(enriched):
    html = generate_html_report(enriched)

    # Compliance references render as chips with framework + control_id
    assert "NIST SP 800-53 Rev. 5" in html


def test_cli_compliance_summary():
    result = runner.invoke(
        app,
        ["audit", "-c", str(FIXTURE)],
    )

    assert result.exit_code == 0
    assert "Mapped controls: 150/150" in result.output
    assert "Mapping coverage: 100.0%" in result.output


def test_cli_json_compliance_export(tmp_path):
    output = tmp_path / "assessment.json"

    result = runner.invoke(
        app,
        [
            "audit",
            "-c", str(FIXTURE),
            "-o", str(output),
        ],
    )

    assert result.exit_code == 0

    report = json.loads(output.read_text())

    assert report["compliance_summary"]["mapped_controls"] == 150


def test_cli_html_compliance_export(tmp_path):
    output = tmp_path / "assessment.html"

    result = runner.invoke(
        app,
        [
            "audit",
            "-c", str(FIXTURE),
            "-o", str(output),
        ],
    )

    assert result.exit_code == 0
    assert "Compliance Mapping Summary" in output.read_text()
