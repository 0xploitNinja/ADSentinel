"""One-command bounded live posture assessment and private reports."""

import html
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter, ValidationError

from adsentinel.collectors.assessment_orchestrator import (
    ScopedAssessmentResult,
    assess_scoped_collections,
)
from adsentinel.collectors.base import CollectionError
from adsentinel.collectors.baseline_import import BaselineImportError, load_baseline
from adsentinel.collectors.controller_identity import DomainControllerIdentity
from adsentinel.collectors.evidence_scope import EvidenceScope, ScopeType
from adsentinel.collectors.live import (
    absent_posture,
    download_posture,
    measure_ldaps,
    parse_posture,
    tls_context,
    validate_posture_url,
)
from adsentinel.collectors.scoped_collection import ScopedCollection
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.models import Severity, Status
from adsentinel.history.models import HistoryError, Profile, compare_snapshots, create_snapshot
from adsentinel.history.store import SnapshotStore
from adsentinel.reporting.scoped_html_report import generate_scoped_html_report
from adsentinel.reporting.scoped_json_report import generate_scoped_json_report

SEVERITIES = [severity.value for severity in Severity]


def remediation_worklist(result: ScopedAssessmentResult) -> dict:
    """Separate verified-by-assessment failures from missing or unresolved evidence."""
    failed = {}
    gaps = {}
    for scoped in result.aggregation.assessments:
        for finding in scoped.assessment.findings:
            if finding.status == Status.FAIL:
                row = failed.setdefault(finding.finding_id, {
                    "control_id": finding.finding_id, "title": finding.title,
                    "severity": finding.severity.value, "failed_instances": 0,
                    "remediation": finding.remediation, "verification": finding.verification,
                })
                row["failed_instances"] += 1
            elif finding.status in (Status.NOT_ASSESSED, Status.ERROR):
                row = gaps.setdefault(finding.finding_id, {
                    "control_id": finding.finding_id, "title": finding.title,
                    "not_assessed": 0, "errors": 0,
                })
                row["not_assessed" if finding.status == Status.NOT_ASSESSED else "errors"] += 1
    return {
        "failed_controls": sorted(failed.values(), key=lambda row: (
            SEVERITIES.index(row["severity"]), row["control_id"],
        )),
        "evidence_gaps": sorted(gaps.values(), key=lambda row: row["control_id"]),
        "interpretation": "Evidence gaps are not proven failures or successes.",
        "remediation_performed": False,
    }


def _private_file(path: Path, content: str) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                   "w", encoding="utf-8") as handle:
        handle.write(content)


def _json(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _overview(summary: dict) -> str:
    def escape(value):
        return html.escape(str(value), quote=True)
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(check[key])}</td>" for key in
                         ("check", "status", "detail", "recommendation")) + "</tr>"
        for check in summary["transport_checks"]
    )
    snapshot = summary["snapshot"]
    metrics = "".join(
        f"<li>{escape(key)}: {escape(snapshot[key])}</li>"
        for key in ("total_controls", "passed", "failed", "not_assessed", "not_applicable", "completeness")
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>ADSentinel live posture</title>
<style>body{{background:#f7f8fa;color:#1b2533;font:16px system-ui;margin:0}}
main{{max-width:1000px;margin:auto;padding:24px}}table{{width:100%;border-collapse:collapse}}
td,th{{padding:12px;border-bottom:1px solid #ccc;text-align:left;vertical-align:top}}
section{{background:white;border:1px solid #ddd;border-radius:12px;padding:20px;margin:16px 0}}
a{{color:#1d4ed8}}.small{{color:#475569}}@media(max-width:600px){{main{{padding:10px}}td,th{{padding:5px}}}}</style>
</head><body><main><h1>ADSentinel — bounded live posture</h1>
<p>{escape(summary["controller"])} · {escape(summary["domain"])}</p>
<section><h2>Direct transport measurement</h2><table><thead><tr><th>Check</th><th>Status</th>
<th>Observation</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table>
<p class="small">A successful verified handshake does not establish directory permissions, LDAP
signing policy, older-protocol disablement, or comprehensive directory security.</p></section>
<section><h2>Catalog assessment</h2><p>Source: {escape(summary["posture_source"]["status"])}</p>
<ul>{metrics}</ul><p><a href="assessment.html">Full assessment</a> ·
<a href="assessment.json">JSON report</a> · <a href="remediation.json">Remediation worklist</a></p>
<p class="small">Transport observations are separate from the 150 control definitions.
Missing evidence is not a control pass. No credentials, directory enumeration, or AD modifications.</p>
</section></main></body></html>"""


def live(
    domain: Annotated[str, typer.Option("--domain", help="Declared authorized AD domain.")],
    controller: Annotated[str, typer.Option("--controller", help="One explicitly authorized controller FQDN.")],
    authorization: Annotated[str, typer.Option("--authorization", help="Approved assessment reference.")],
    ca_file: Annotated[Path | None, typer.Option("--ca-file", help="Approved enterprise CA bundle.")] = None,
    posture_url: Annotated[str | None, typer.Option("--posture-url", help="Approved same-domain HTTPS posture API.")] = None,
    use_bearer_token: Annotated[bool, typer.Option("--use-bearer-token")] = False,
    max_age_minutes: Annotated[int, typer.Option("--max-age-minutes", min=1, max=10080)] = 60,
    timeout: Annotated[int, typer.Option("--timeout", min=1, max=15)] = 5,
    profile: Annotated[str, typer.Option("--profile", "-p")] = "live",
    output_directory: Annotated[Path, typer.Option("--output-directory", "-o")] = Path("private/live-runs"),
    database: Annotated[Path, typer.Option("--database")] = Path("private/live-history.sqlite3"),
    baseline: Annotated[Path | None, typer.Option("--baseline", "-b")] = None,
    require_complete: Annotated[bool, typer.Option("--require-complete")] = False,
    fail_on_findings: Annotated[bool, typer.Option("--fail-on-findings")] = False,
) -> None:
    """Measure one controller's verified TLS health and assess approved posture evidence."""
    run_directory = None
    try:
        identity = DomainControllerIdentity(domain=domain, fqdn=controller)
        TypeAdapter(Profile).validate_python(profile, strict=True)
        if not authorization.strip() or len(authorization) > 200:
            raise CollectionError("A valid assessment authorization reference is required.")
        if posture_url is not None:
            validate_posture_url(posture_url, domain=identity.domain)
        elif use_bearer_token:
            raise CollectionError("A bearer token requires an approved posture API.")
        policy = load_baseline(baseline) if baseline is not None else SecurityBaseline()
        context = tls_context(ca_file)
        health = measure_ldaps(identity, context=context, timeout=timeout)
        source_error = False
        collection = absent_posture(identity.domain)
        source = {"kind": "none", "status": "Not supplied"}
        if posture_url is not None:
            try:
                response = download_posture(
                    posture_url, domain=identity.domain, context=context, timeout=timeout,
                    use_bearer_token=use_bearer_token,
                )
                collection, source = parse_posture(
                    response, domain=identity.domain, max_age_minutes=max_age_minutes,
                )
            except CollectionError:
                source_error = True
                source = {"kind": "approved_https_posture_api", "status": "Unavailable"}
        result = assess_scoped_collections(
            (ScopedCollection(
                scope=EvidenceScope(scope_type=ScopeType.DOMAIN, domain=identity.domain),
                collection=collection,
            ),), domain=identity.domain, baseline=policy,
        )
        snapshot = create_snapshot(result, profile=profile, baseline=policy)
        store = SnapshotStore(database)
        comparison = None
        if database.exists() or database.is_symlink():
            records = store.list(profile=profile, limit=1)
            if records:
                try:
                    comparison = compare_snapshots(records[0], snapshot)
                except HistoryError:
                    comparison = {"status": "Not comparable: scope or policy changed."}
        summary = {
            "domain": identity.domain, "controller": identity.fqdn,
            "transport_checks": health, "posture_source": source,
            "snapshot": snapshot.summary(), "comparison": comparison,
            "limitations": [
                "Only one declared controller was contacted for a verified TLS handshake.",
                "No LDAP authentication, directory enumeration or modification was performed.",
                "Transport measurements do not establish directory control compliance.",
                "HTTPS assessment scope is domain-level normalized evidence only.",
            ],
        }
        output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        run_directory = Path(tempfile.mkdtemp(prefix="run-", dir=output_directory))
        report = generate_scoped_json_report(result)
        report["live_transport"] = health
        report["posture_source"] = source
        _private_file(run_directory / "assessment.json", _json(report))
        _private_file(run_directory / "assessment.html", generate_scoped_html_report(result))
        _private_file(run_directory / "remediation.json", _json(remediation_worklist(result)))
        _private_file(run_directory / "summary.json", _json(summary))
        _private_file(run_directory / "index.html", _overview(summary))
        store.append(snapshot)
    except (CollectionError, HistoryError, BaselineImportError, ValidationError, OSError, ValueError):
        if run_directory is not None:
            shutil.rmtree(run_directory, ignore_errors=True)
        typer.echo("Unable to perform the bounded live posture assessment.", err=True)
        raise typer.Exit(code=2) from None
    typer.echo(_json({**summary, "report_directory": str(run_directory)}))
    if source_error or any(check["status"] == "Unavailable" for check in health):
        raise typer.Exit(code=2)
    if require_complete and not snapshot.is_complete:
        raise typer.Exit(code=3)
    if fail_on_findings and (
        snapshot.status.failed or any(check["status"] == "Fail" for check in health)
    ):
        raise typer.Exit(code=1)
