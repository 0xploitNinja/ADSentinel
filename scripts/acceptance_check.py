"""Run the installed ADSentinel CLI against bundled synthetic evidence only."""
import csv
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AcceptanceError(Exception):
    """A release acceptance check did not meet its expected result."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AcceptanceError(message)


def run_acceptance(root: Path = ROOT) -> dict:
    root = root.resolve()
    fixtures = root / "tests/fixtures"
    expected_version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]

    with tempfile.TemporaryDirectory(prefix="adsentinel-acceptance-") as directory:
        work = Path(directory)

        def cli(*args: str, code: int = 0) -> str:
            # Isolated interpreter avoids importing the source tree via PYTHONPATH/cwd.
            result = subprocess.run(
                [sys.executable, "-I", "-m", "adsentinel", *args],
                check=False, cwd=work, capture_output=True, text=True, timeout=45,
            )
            require(result.returncode == code, f"Unexpected exit code for {args[0]}: {result.returncode}")
            return result.stdout

        require(expected_version in cli("version"), "Package version mismatch.")
        require("--controller" in cli("live", "--help"), "Live command not installed.")
        fixture = str(fixtures / "expanded_assurance_configuration.json")
        cli("audit", "-c", fixture, "--require-complete", "--fail-on-findings", "-o", "assessment.json")
        cli("audit", "-c", fixture, "--require-complete", "--fail-on-findings", "-o", "assessment.html")
        assessment = json.loads((work / "assessment.json").read_text())
        require(assessment["summary"]["total_controls"] == 150, "Inventory mismatch.")
        require(assessment["summary"]["passed"] == 149, "Synthetic complete fixture mismatch.")
        require("Access Control Security" in (work/"assessment.html").read_text(), "HTML report mismatch.")
        mapping = assessment["compliance_summary"]
        require(mapping["mapped_controls"] == 150, "Draft mapping coverage mismatch.")
        require(mapping["unmapped_controls"] == 0, "Draft mapping inventory mismatch.")
        cli("evidence", "template", "--domain", "lab.example.com", "-o", "blank.csv")
        cli("evidence", "import-csv", "-i", "blank.csv", "--domain",
            "lab.example.com", "-o", "blank.json")
        readiness = json.loads(cli("evidence", "validate", "-c", "blank.json",
                                   "--require-complete", code=3))
        require(readiness["supplied_fields"] == 0, "Blank evidence was not empty.")
        require(readiness["status_counts"]["Not Assessed"] == 149, "Blank evidence was assessed.")
        complete = json.loads(cli("evidence", "validate", "-c", fixture, "--require-complete"))
        require(complete["is_complete"] and complete["supplied_fields"] == 149,
                "Complete evidence readiness mismatch.")
        require(not complete["manual_evidence_independently_verified"], "Attestation claim mismatch.")
        # Existing reports must never be overwritten.
        original = (work / "assessment.json").read_bytes()
        cli("audit", "-c", fixture, "-o", "assessment.json", code=2)
        require((work / "assessment.json").read_bytes() == original, "Report was overwritten.")
        cli("audit", "-c", str(fixtures/"domain_configuration.json"), "--require-complete", code=3)

        for name in ("collection_manifest", "posture_complete_manifest"):
            manifest = json.loads((root/"examples"/f"{name}.json").read_text())
            for source in manifest["configuration"]["sources"]:
                path = (root / source["path"]).resolve()
                require(path.is_relative_to(fixtures.resolve()), "Synthetic fixture escaped fixture directory.")
                source["path"] = str(path)
            (work/f"{name}.json").write_text(json.dumps(manifest))
        common = ("history", "record", "-p", "acceptance", "-d", "history.sqlite3", "-c")
        before = json.loads(cli(*common, "collection_manifest.json", "--require-complete", code=3))
        after = json.loads(cli(*common, "posture_complete_manifest.json",
                               "--require-complete", "--fail-on-findings"))
        require(before["completeness"] == 6.62, "Partial completeness mismatch.")
        require(after["completeness"] == 100.0, "Complete assessment mismatch.")
        require(before["comparison_group"] == after["comparison_group"], "Comparison group mismatch.")
        comparison = json.loads(cli(
            "history", "compare", "--before", before["snapshot_id"], "--after",
            after["snapshot_id"], "-d", "history.sqlite3",
        ))
        require(comparison["deltas"]["completeness_percentage_points"] == 93.38, "History delta mismatch.")
        listing = json.loads(cli("history", "list", "-p", "acceptance", "-d", "history.sqlite3"))
        require(len(listing) == 2, "History listing mismatch.")
        export = json.loads(cli(
            "history", "export", "-p", "acceptance", "-d", "history.sqlite3", "-o", "history.csv"
        ))
        require(export["exported_snapshots"] == 2, "History count mismatch.")
        with (work / "history.csv").open(newline="") as handle:
            require(len(list(csv.DictReader(handle))) == 2, "CSV record count mismatch.")
        # Verify a new batch in a private synthetic evidence inbox.
        inbox = work / "inbox"
        inbox.mkdir()
        shutil.copyfile(fixture, inbox / "configuration.json")
        feed = json.loads((root / "examples/posture_complete_manifest.json").read_text())
        feed["configuration"]["sources"][0]["path"] = "configuration.json"
        (work / "feed.json").write_text(json.dumps(feed))
        ready = json.loads(cli("feed", "check", "-c", "feed.json", "--inbox", str(inbox)))
        require(ready["status"] == "ready" and ready["network_collection"] is False,
                "Feed health mismatch.")
        refreshed = json.loads(cli(
            "feed", "refresh", "-c", "feed.json", "--inbox", str(inbox),
            "-p", "feed-acceptance", "-d", "feed-history.sqlite3", "-o", "feed-report.json",
            "--require-complete", "--fail-on-findings",
        ))
        require(refreshed["snapshot"]["completeness"] == 100.0, "Feed assessment mismatch.")
        require(refreshed["evidence_feed"]["origin_independently_verified"] is False,
                "Feed provenance claim mismatch.")
        profile = {
            "profile": "posture-acceptance",
            "domain": "lab.example.com",
            "authorization_reference": "LAB-TEST-001",
            "source": {"kind": "local_manifest", "manifest": "feed.json", "inbox": "inbox"},
            "database": "posture-history.sqlite3",
            "output_directory": "posture-runs",
        }
        (work / "posture.json").write_text(json.dumps(profile))
        automated = json.loads(cli("posture", "-c", "posture.json", "--require-complete"))
        require(automated["ldaps_required"] is False, "Posture must not require LDAPS.")
        require(automated["snapshot"]["completeness"] == 100.0, "Posture completeness mismatch.")
        require(automated["coverage"]["methods"]["configuration_review"]["total"] == 23,
                "Configuration evaluation coverage mismatch.")
        require(automated["coverage"]["methods"]["manual_attestation"]["total"] == 127,
                "Manual attestation coverage mismatch.")
        again = json.loads(cli("posture", "-c", "posture.json", "--require-complete"))
        require(again["comparison"]["deltas"]["completeness_percentage_points"] == 0,
                "Posture history mismatch.")
        require((Path(automated["report_directory"]) / "remediation.json").is_file(),
                "Posture remediation worklist missing.")
        return {
            "version": expected_version, "synthetic_acceptance": "passed",
            "control_inventory": 150, "complete_fixture_passed": 149,
            "draft_mapped_controls": 150, "evidence_workbook_acceptance": "passed",
            "administrator_feed_acceptance": "passed",
            "live_command_installed": True,
            "automated_posture_acceptance": "passed",
            "partial_domain_completeness": 6.62, "complete_domain_completeness": 100.0,
            "history_comparison_delta_percentage_points": 93.38,
        }


def main() -> int:
    try:
        print(json.dumps(run_acceptance(), indent=2))
        return 0
    except (AcceptanceError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"Acceptance check failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
