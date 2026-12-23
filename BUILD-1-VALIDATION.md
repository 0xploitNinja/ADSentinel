# ADSentinel — Build 1 consolidation

Built from the user-supplied source archive; project version remains 0.1.0.
Validated on Linux with Python 3.12.16. The original project modules, tests,
fixtures, baselines and report templates are retained.

## Validation

| Check | Result |
|---|---|
| Initial full suite | 3,453 passed, 17 failed |
| Final full suite | 3,486 passed, 0 failed |
| Combined statement/branch coverage | 98.15% |
| Ruff (application, tests and scripts) | Passed |
| Wheel build | Passed |
| Installed-wheel JSON and HTML export from outside source tree | Passed |
| Synthetic complete fixture | 87 total, 86 passed, 1 not applicable, 0 failed |
| Synthetic complete fixture completeness | 100% |

The 16 new test cases explicitly validate ACL compliance reference inventory,
metadata, provenance and assessment-status preservation. Nine existing test
files were updated for the expanded control inventory and catalog. Existing
security assessment logic, historical evidence fixtures and pre-existing 75
catalog mapping lists were not modified.

## Catalog

Catalog version 0.9.0-draft: 87 mapped controls and 273 supporting reference
associations, including 33 new ACL associations. Those associations reuse
existing catalog reference identifiers and are provisional, not independently
verified for regulatory sufficiency. 100% mapping coverage is not compliance.

## Run locally

From the extracted ADSentinel directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q --cov=adsentinel --cov-branch
python -m ruff check adsentinel tests scripts
adsentinel audit --config tests/fixtures/access_control_configuration.json --require-complete --fail-on-findings
```

An installable wheel is included in dist/ for convenience. It requires the
declared Python dependencies, which are not bundled. Use a fresh virtual
environment for installation. The wheel does not include the test fixtures;
the source tree does.

## Limitations

Build 1 is an offline posture assessment release candidate, not a live Active
Directory collector or attack-path analyzer. Evidence authenticity and actual
effective permissions are not independently verified. Full deployment,
platform compatibility validation, and independent review of draft mappings
remain future work. Preserve your existing Git repository and review changes
before merging this package. No Git history is present in the archive.
