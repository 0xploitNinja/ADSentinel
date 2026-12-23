"""Single-command approved posture assessment without an LDAPS dependency."""

import html
import json
import shutil
import tempfile
from pathlib import Path
from typing import Annotated

import typer

from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
    assess_scoped_collections,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline
from adsentinel.collectors.evidence_scope import EvidenceScope, ScopeType
from adsentinel.collectors.feed import staged_feed
from adsentinel.collectors.live import download_posture, parse_posture, tls_context
from adsentinel.collectors.live_cli import _json, _private_file, remediation_worklist
from adsentinel.collectors.manifest import load_collection_manifest
from adsentinel.collectors.manifest_executor import execute_manifest
from adsentinel.collectors.posture_profile import HttpsSnapshotSource, load_profile
from adsentinel.collectors.posture_scope import CertificateServicesScope, effective_baseline
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.models import Status
from adsentinel.history.models import HistoryError, compare_snapshots, create_snapshot
from adsentinel.history.store import SnapshotStore
from adsentinel.reporting.scoped_html_report import generate_scoped_html_report
from adsentinel.reporting.scoped_json_report import generate_scoped_json_report


def assessment_coverage(result: ScopedAssessmentResult) -> dict:
    """Count automated configuration evaluation separately from attestation review."""
    methods: dict[str, dict[str, int]] = {}
    for scoped in result.aggregation.assessments:
        for finding in scoped.assessment.findings:
            counts = methods.setdefault(finding.assessment_method, {status.value: 0 for status in Status})
            counts[finding.status.value] += 1
    output = {}
    for method, counts in sorted(methods.items()):
        total = sum(counts.values())
        applicable = total - counts[Status.NOT_APPLICABLE.value]
        assessed = counts[Status.PASS.value] + counts[Status.FAIL.value]
        output[method] = {
            "total": total, "applicable": applicable, "assessed": assessed,
            "completeness": round(100 * assessed / applicable, 2) if applicable else None,
            "status_counts": counts,
        }
    return {
        "methods": output,
        "independent_verification_claimed": False,
        "note": "Configuration evaluation uses approved supplied values; attestations require evidence references.",
    }


def _overview(summary: dict) -> str:
    def escape(value):
        return html.escape(str(value), quote=True)

    snapshot = summary["snapshot"]
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(v)}</td>" for v in (
            method, values["total"], values["assessed"], values["applicable"], values["completeness"],
        )) + "</tr>"
        for method, values in summary["coverage"]["methods"].items()
    )
    scope = summary["certificate_services_scope"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>ADSentinel posture assessment</title>
<style>body{{background:#f7f8fa;color:#142033;font:16px system-ui;margin:0}}
main{{max-width:960px;margin:auto;padding:24px}}section{{background:white;border:1px solid #ddd;
padding:20px;border-radius:12px;margin:16px 0}}table{{width:100%;border-collapse:collapse}}
td,th{{padding:10px;border-bottom:1px solid #ddd;text-align:left}}a{{color:#1d4ed8}}</style>
</head><body><main><h1>ADSentinel posture assessment</h1>
<p>{escape(summary["domain"])} · {escape(summary["source"]["kind"])}</p>
<section><h2>Assessment summary</h2>
<p>{escape(snapshot["passed"])} passed · {escape(snapshot["failed"])} failed ·
{escape(snapshot["not_assessed"])} not assessed · {escape(snapshot["not_applicable"])} not applicable</p>
<p>Completeness: {escape(snapshot["completeness"])}%</p>
<p><a href="assessment.html">Detailed HTML report</a> · <a href="assessment.json">JSON report</a> ·
<a href="remediation.json">Remediation worklist</a> · <a href="coverage.json">Coverage breakdown</a></p>
</section><section><h2>Assessment coverage by method</h2>
<table><thead><tr><th>Method</th><th>Total</th><th>Assessed</th>
<th>Applicable</th><th>Completeness (%)</th></tr></thead><tbody>{rows}</tbody></table>
<p>Evaluation of supplied values is not independently verified collection. Missing evidence is never a pass.</p></section>
<section><h2>Certificate Services applicability</h2><p>{escape(scope["status"])} — {escape(scope["origin"])}</p>
<p>{escape(len(scope["approved_exclusions"]))} explicitly approved exclusions. Unconfirmed controls remain required.</p>
<p>This mode uses approved evidence sources, not native directory enumeration; LDAPS is not required.</p>
</section></main></body></html>"""


def posture(
    configuration: Annotated[Path, typer.Option("--config", "-c", help="Approved assessment profile JSON.")],
    require_complete: Annotated[bool, typer.Option("--require-complete")] = False,
    fail_on_findings: Annotated[bool, typer.Option("--fail-on-findings")] = False,
) -> None:
    """Refresh approved posture evidence, assess, report, and retain aggregate history."""
    run_directory = None
    try:
        profile = load_profile(configuration)
        base = configuration.resolve(strict=True).parent

        def located(path: Path) -> Path:
            return base / path

        policy = load_baseline(located(profile.baseline)) if profile.baseline is not None else SecurityBaseline()
        declared = profile.certificate_services_scope
        source = profile.source
        if isinstance(source, HttpsSnapshotSource):
            raw = download_posture(
                source.url, domain=profile.domain,
                context=tls_context(located(source.ca_file) if source.ca_file is not None else None),
                timeout=source.timeout, use_bearer_token=source.use_bearer_token,
            )
            collection, metadata = parse_posture(raw, domain=profile.domain, max_age_minutes=source.max_age_minutes)
            assertion = metadata.pop("certificate_services_scope", None)
            supplied = CertificateServicesScope.model_validate_json(json.dumps(assertion)) if assertion is not None else None
            policy, applicability = effective_baseline(
                policy, declared, supplied, accept_source_applicability=profile.accept_source_applicability,
            )
            result = assess_scoped_collections((
                ScopedCollection(
                    scope=EvidenceScope(scope_type=ScopeType.DOMAIN, domain=profile.domain),
                    collection=collection,
                ),
            ), domain=profile.domain, baseline=policy)
        else:
            manifest = load_collection_manifest(located(source.manifest))
            scope = manifest.configuration.scope
            if scope.domain.casefold() != profile.domain.casefold() or (
                scope.authorization_reference != profile.authorization_reference
            ):
                raise CollectionError("Profile and manifest declared scope do not match.")
            policy, applicability = effective_baseline(
                policy, declared, None, accept_source_applicability=False,
            )
            with staged_feed(
                manifest, inbox=located(source.inbox), max_age_minutes=source.max_age_minutes,
            ) as (staged, health):
                result = execute_manifest(staged, baseline=policy)
            metadata = {"kind": "administrator_local_feed", **health.summary()}

        coverage = assessment_coverage(result)
        snapshot = create_snapshot(result, profile=profile.profile, baseline=policy)
        database = located(profile.database)
        store = SnapshotStore(database)
        comparison = None
        if database.exists() or database.is_symlink():
            records = store.list(profile=profile.profile, limit=1)
            if records:
                try:
                    comparison = compare_snapshots(records[0], snapshot)
                except HistoryError:
                    comparison = {"status": "Not comparable: scope or policy changed."}
        summary = {
            "domain": profile.domain, "source": metadata, "snapshot": snapshot.summary(),
            "certificate_services_scope": applicability, "coverage": coverage,
            "comparison": comparison, "ldaps_required": False, "native_directory_enumeration": False,
        }
        output_directory = located(profile.output_directory)
        output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        run_directory = Path(tempfile.mkdtemp(prefix="run-", dir=output_directory))
        report = generate_scoped_json_report(result)
        report["posture_source"] = metadata
        report["certificate_services_scope"] = applicability
        report["coverage"] = coverage
        _private_file(run_directory / "assessment.json", _json(report))
        _private_file(run_directory / "assessment.html", generate_scoped_html_report(result))
        _private_file(run_directory / "remediation.json", _json(remediation_worklist(result)))
        _private_file(run_directory / "coverage.json", _json(coverage))
        _private_file(run_directory / "summary.json", _json(summary))
        _private_file(run_directory / "index.html", _overview(summary))
        store.append(snapshot)
    except (CollectionError, HistoryError, BaselineImportError, OSError, ValueError):
        if run_directory is not None:
            shutil.rmtree(run_directory, ignore_errors=True)
        typer.echo("Unable to refresh approved posture evidence. No completed assessment was recorded.", err=True)
        raise typer.Exit(code=2) from None
    typer.echo(_json({**summary, "report_directory": str(run_directory)}))
    if require_complete and not snapshot.is_complete:
        raise typer.Exit(code=3)
    if fail_on_findings and snapshot.status.failed:
        raise typer.Exit(code=1)
