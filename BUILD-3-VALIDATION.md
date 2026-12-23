# Build 3 validation — v0.3.0

## Source regression results

| Check | Python 3.12.16 | Python 3.13.5 |
|---|---:|---:|
| Automated tests | 3,566 passed | 3,566 passed |
| Statement/branch coverage (application package) | 98.00% | 98.00% |
| Test warnings on final run | 0 | 0 |

The test environment was Linux x86-64. SQLite test fixtures now explicitly close
connections, and the Python 3.13 final regression used
`-W error::ResourceWarning`. Ruff passed for application, tests and scripts.
The 32 new installer tests are included in the test count; coverage measures
the application package, not the standalone installer.

## Release scope

- Version 0.3.0, 87 controls, 12 modules, 86 evidence fields.
- Existing offline assessment, historical evidence fixtures, and aggregate history preserved.
- Bundled Linux CPython 3.12/3.13 offline installer, pinned wheels, integrity manifest,
  source and wheel distributions, deployment guide and synthetic acceptance script.
- CI workflow supplied; no remote CI or production deployment performed.

Installed-package checks are recorded separately in
`release/BUILD-3-ACCEPTANCE-RESULTS.md` in the full release archive. This source-regression
record is also included in the sdist. No live environment or independent
security audit was performed. See [deployment](docs/deployment.md) for scope and
requirements.
