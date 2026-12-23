# ADSentinel Build 2 — recurring offline posture assessment

Version: 0.2.0. Built from the saved Build 1 source archive. All existing security
modules, baselines, and draft catalog references are unchanged. The original
audit, collect and assess workflows remain available. The CLI version test
was updated for the new package version.

## Validation

Environment: Linux, Python 3.12.16.

| Check | Result |
|---|---|
| Build 1 tests preserved | 3,486 |
| New history tests | 48 |
| Full regression suite | 3,534 passed, 0 failed |
| Combined statement/branch coverage | 98.00% |
| Ruff (application, tests, scripts) | Passed |
| Wheel build and installed-wheel smoke tests | Passed |
| Installed-wheel history record/list/compare/export | Passed |
| Installed-wheel legacy JSON/HTML export | Passed |
| Existing security control inventory | 87 |
| Existing assessment modules | 12 |
| Draft supporting associations | 273 |

Synthetic repeat-assessment demonstration:

| Metric | Partial evidence | Complete domain-scoped evidence |
|---|---:|---:|
| Total control instances | 87 | 87 |
| Applicable controls | 73 | 73 |
| Assessed controls | 9 | 73 |
| Passed | 9 | 73 |
| Failed | 0 | 0 |
| Not assessed | 64 | 0 |
| Assessment completeness | 12.33% | 100% |
| Pass rate among assessed controls | 100% | 100% |

The comparison yields +87.67 percentage points in completeness, with no pass
rate change. This is synthetic evidence coverage, not proof of remediation.

## Reproduction

From the extracted ADSentinel directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q --cov=adsentinel --cov-branch
python -m ruff check adsentinel tests scripts
adsentinel history record --config examples/collection_manifest.json --profile lab
adsentinel history record --config examples/posture_complete_manifest.json --profile lab --require-complete
adsentinel history list --profile lab
adsentinel history export --profile lab --output private/lab-history.csv
```

Use the recorded snapshot IDs for `history compare`. See
`docs/posture_history.md` for comparison requirements and safeguards.

## Design decisions and limitations

- Recurring assessments use explicit invocations over administrator-supplied
  local evidence; no background polling or live directory collection.
- A private local SQLite database records only aggregate metrics and
  compatibility fingerprints, not raw evidence or object-level findings.
- CSV contains an opaque comparison-group identifier for grouping trends.
- Comparisons fail on different declared scopes, baselines, control inventories,
  or versions. Incomplete evidence and changed denominators are flagged.
- The database is not encrypted or cryptographically tamper-proof. POSIX file
  permission checks protect owner-only access; Windows requires operator ACLs.
- The package does not perform credential collection, attack-path discovery,
  exploitation, or live AD enumeration. It has not been validated on an actual
  enterprise directory, nor tested on Windows or macOS in Build 2.
- The source archive excludes generated databases, exports, venv and cache
  files. The wheel does not bundle third-party dependencies or test fixtures.
- Draft compliance mappings require independent review; mapping coverage does
  not establish compliance. Production deployment and lab validation remain
  Build 3 activities.
