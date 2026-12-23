from pathlib import Path

import pytest
from typer.testing import CliRunner

from adsentinel.cli import app
from adsentinel.collectors.manifest import (
    load_collection_manifest,
)
from adsentinel.collectors.manifest_executor import (
    execute_manifest,
)
from adsentinel.compliance.aggregation import (
    summarize_scoped_compliance,
)
from adsentinel.reporting.scoped_html_report import (
    generate_scoped_html_report,
)
from adsentinel.reporting.scoped_json_report import (
    generate_scoped_json_report,
)

MANIFEST = Path("examples/collection_manifest.json")

FRAMEWORKS = (
    "ISO/IEC 27001:2022",
    "NIST SP 800-53 Rev. 5",
    "PCI DSS v4.0.1",
)

runner = CliRunner()


@pytest.fixture
def result():
    return execute_manifest(
        load_collection_manifest(MANIFEST)
    )


@pytest.fixture
def report(result):
    return generate_scoped_json_report(result)


@pytest.fixture
def html(result):
    return generate_scoped_html_report(result)


def test_scoped_compliance_catalog(result):
    for scoped in result.aggregation.assessments:
        assert scoped.assessment.compliance_summary[
            "catalog_version"
        ] == "1.0.0-draft"


def test_scoped_compliance_reference_count(result):
    for scoped in result.aggregation.assessments:
        references = sum(
            len(finding.compliance)
            for finding in scoped.assessment.findings
        )

        assert references == 389


def test_json_compliance_summary(report, result):
    assert report["compliance_summary"] == (
        summarize_scoped_compliance(
            result.aggregation
        )
    )


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_json_framework_coverage(report, framework):
    summary = report["compliance_summary"]

    assert framework in summary["frameworks"]


def test_json_assessment_integrity(report):
    assert report["summary"]["passed"] == 9
    assert report["summary"]["failed"] == 0

    assert report["summary"][
        "assessment_completeness"
    ] == 6.62

    assert not report["summary"]["is_complete"]


def test_json_evidence_provenance(report):
    for scope in report["scopes"]:
        assert scope["normalization"]["provenance"]


def test_json_compliance_limitations(report):
    limitations = report["limitations"]

    assert (
        "Compliance mappings are not included in scoped assessments."
        not in limitations
    )

    assert (
        "Mapping coverage does not establish regulatory compliance."
        in limitations
    )


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_html_frameworks(html, framework):
    assert framework in html


@pytest.mark.parametrize(
    "section",
    (
        "Compliance Mapping Summary",
        "Framework Mapping Coverage",
        "Mapped Control Assessment Status",
        "Compliance References",
        "Mapping Relationship",
        "Reference Source",
        "Evidence Provenance",
    ),
)
def test_html_compliance_sections(html, section):
    assert section in html


def test_html_framework_cards(html):
    assert html.count(
        'class="framework-card"'
    ) == 4


def test_html_individual_references(html):
    assert html.count(
        'class="compliance-reference"'
    ) == 389


def test_html_security_policy(html):
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "<script" not in html.lower()


def test_html_compliance_disclaimer(html):
    assert "do not establish regulatory compliance" in html
    assert "not regulatory applicability" in html


def test_cli_compliance_summary():
    response = runner.invoke(
        app,
        ["assess", "--config", str(MANIFEST)],
        terminal_width=180,
    )

    assert response.exit_code == 0
    assert "Compliance Mapping Summary" in response.output
    assert "Unique mapped controls: 150/150" in response.output

    for framework in FRAMEWORKS:
        assert framework in response.output


def test_cli_compliance_disclaimer():
    response = runner.invoke(
        app,
        ["assess", "--config", str(MANIFEST)],
        terminal_width=180,
    )

    assert response.exit_code == 0

    normalized_output = " ".join(
        response.output.split()
    )

    assert (
        "do not establish regulatory compliance"
        in normalized_output
    )


def test_cli_incomplete_assessment_exit_code():
    response = runner.invoke(
        app,
        [
            "assess",
            "--config",
            str(MANIFEST),
            "--require-complete",
        ],
        terminal_width=180,
    )

    assert response.exit_code == 3
    assert "Compliance Mapping Summary" in response.output


def test_cli_fail_on_findings_exit_code():
    response = runner.invoke(
        app,
        [
            "assess",
            "--config",
            str(MANIFEST),
            "--fail-on-findings",
        ],
        terminal_width=180,
    )

    assert response.exit_code == 0
    assert "Compliance Mapping Summary" in response.output
