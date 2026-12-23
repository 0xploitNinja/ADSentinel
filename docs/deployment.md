# Release candidate deployment (Build 4)

ADSentinel v0.4.0 is an offline security-posture assessment application. It processes
explicitly supplied configuration evidence and attestations. It does not discover
hosts, query domain controllers, collect credentials, infer attack paths or execute
remediation. All included acceptance checks use synthetic local evidence.

## Supported release bundle

The offline installer includes pinned wheels for Linux x86-64, CPython 3.12 and 3.13,
and glibc 2.28 or newer. No administrator privilege or internet connection is required
by the installer. Other platforms may build from source, but have not been validated
for this release. Python 3.11 remains a declared source-package minimum, not a bundled
offline installation target.

Extract the release ZIP to a user-owned directory, enter ADSentinel, and run:

```bash
python3 scripts/install_release.py --verify-only
python3 scripts/install_release.py --venv .venv-release --dev
source .venv-release/bin/activate
adsentinel version
python scripts/acceptance_check.py
```

Omit `--dev` for runtime-only installation. Select a fresh virtual environment path;
the installer refuses to modify an existing environment. The wheelhouse and index
are included in the full release bundle, not the source distribution. Verification
checks files against a bundled SHA-256 manifest for corruption or mismatch; this
manifest is not signed and cannot independently establish provenance. Obtain the
bundle from a trusted channel.

## Local operational workflow

Use the synthetic fixture for an initial report:

```bash
adsentinel audit -c tests/fixtures/expanded_assurance_configuration.json --require-complete -o synthetic-report.html
```

For an organization's authorized configuration review, provide administrator-exported
evidence through the existing JSON configuration or offline manifest formats.
Check domain and controller scope, evidence origin and recency, and manual
attestations before interpreting a result. Never substitute missing values for
passing evidence. A 100% pass rate on assessed controls is not certification
or proof that an environment is secure.

Older snapshots are retained but comparisons across the expanded inventory are
rejected. The 63 new controls require separately referenced attestations; old
evidence does not imply passing results.

Keep inputs, outputs and aggregate history in user-owned access-restricted storage.
Reports can contain operational security information. Never publish them by default.
The history database is local SQLite, not encrypted or tamper-proof; retain secure
backups according to your organization's retention policy. Do not compare snapshots
across incompatible comparison groups or versions; retain past snapshots and start a
new baseline period after upgrading.

## Release gates

- Verify the full release bundle and install the application in a fresh environment.
- Run the bundled synthetic acceptance checks.
- Run the full test suite and lint checks (development install).
- Review data handling and evidence authorization.
- Validate actual business requirements with authorized administrator exports in a
  representative non-production environment before any operational rollout.
- Review dependency licenses and security advisories using your organization's
  approved process. This release has not undergone an independent vulnerability audit.

```bash
python -m pytest -q --cov=adsentinel --cov-branch
ruff check adsentinel tests scripts
```

The release does not configure a server, start a background service, publish to
GitHub, or perform a production deployment. See the bundled validation records
for the checks actually performed.
