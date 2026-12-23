# Recurring offline posture assessments

Build 2 adds a local history workflow for evidence files supplied by authorized
administrators. It does not connect to directory services or discover accounts,
sessions, permissions, hosts, trust paths, or attack paths. Each invocation of
`history record` performs one assessment of a declared local manifest and appends
an aggregate snapshot.

## Quick start (synthetic demonstration)

From the source directory, activate the installed environment:

```bash
adsentinel history record --config examples/collection_manifest.json --profile lab
adsentinel history record --config examples/posture_complete_manifest.json --profile lab --require-complete
adsentinel history list --profile lab
```

The first bundled example supplies partial evidence for the domain scope. Its
control pass rate is 100% for the assessed subset, but completeness is only
6.62%. The second synthetic example supplies evidence for all applicable
domain-scoped controls. Its completeness is 100% (136 passed, 14 not applicable).
These are illustration results, not assessments of an actual environment.

Copy the earlier and later snapshot IDs printed by the commands:

```bash
adsentinel history compare --before EARLIER_SNAPSHOT_ID --after LATER_SNAPSHOT_ID
adsentinel history export --profile lab --output private/lab-history.csv
```

Replace the example IDs with the actual strings. The comparison reports net
changes in status counts, evidence conflicts, and percentage-point changes in
control pass rate and assessment completeness. It does not claim individual
controls were remediated. CSV export contains only the most recent selected
snapshots, sorted chronologically; it refuses to overwrite an existing file.
Group trend charts by profile and the exported opaque `comparison_group`
identifier; a profile may span different scope or policy versions.

## Using your own supplied evidence

- Obtain approved, local exports through your organization's administrative
  processes. Do not give ADSentinel account passwords, tokens, hashes or keys.
- Prepare a manifest of the approved evidence files with the existing Build 1
  scope and authorization declarations. Source paths remain relative to the
  command's working directory unless absolute paths are explicitly supplied.
- Use a non-sensitive, consistent profile label across assessment dates.
- Record each updated evidence set with the same profile and baseline. For
  detailed current findings, use the existing `adsentinel assess` report command;
  the history database intentionally retains only aggregate metrics.
- Review the warnings accompanying every comparison. Lower failure counts may
  simply reflect missing evidence.

The history commands use `private/posture.sqlite3` by default. Specify
`--database /path/to/private/history.sqlite3` to choose another location.
Store the database in a directory controlled by the operator. On POSIX, new
databases and CSV exports are created with owner-only permissions; history reads
reject non-private or non-owner databases. On Windows, set the appropriate
directory and file ACLs yourself. All database writes are local transactions.
The built-in CLI provides append/read operations, not edit/delete operations.

## Commands and output

| Command | Required options | Purpose |
|---|---|---|
| `history record` | `--config`, `--profile` | Perform one offline assessment and append a snapshot |
| `history list` | `--profile` | Read up to 100 recent records, newest first |
| `history compare` | `--before`, `--after` | Compare matching scope and policy in chronological order |
| `history export` | `--profile`, `--output` | Write up to 100 recent snapshots to a new CSV |

All four commands accept `--database`. Record also accepts `--baseline`,
`--require-complete`, and `--fail-on-findings`. List and export accept
`--limit` (1–100). Successful command output is JSON for programmatic use.
The CSV is an optional separate artifact.

Exit codes for record retain the existing assessment CLI meanings: 0 success,
1 failed controls when requested, 2 invalid input or operation error, 3
incomplete assessment when requested. When both strict flags are supplied,
incompleteness takes precedence. An assessment that successfully completes
processing is retained even when strict policy returns exit 1 or 3; invalid
evidence or database errors do not create an assessment record.

## Comparison and data limitations

A scope fingerprint is calculated from the declared assessed scopes and domain.
A policy fingerprint is calculated from the effective baseline, control
inventory, software version, applicability version, and catalog version.
Comparisons reject different profiles or fingerprints, including a change to
the declared controller scope even if the controller count is unchanged.
Unknown-scope evidence is counted separately. Fingerprints support compatibility
checks, not proof of identity or evidence authenticity.

The database stores no raw exports, directory object names, controller names,
individual finding IDs/statuses, evidence references, or credentials. Domain and
scope names are hashed for compatibility checks; hash values may still be
guessable, so do not treat the database as anonymized. Profiles and aggregate
metrics may be sensitive. The database is not encrypted or cryptographically
tamper-evident; use approved disk protection, access controls and backups.

Comparison rates are never substituted for completeness. Undefined rates
remain null. Different assessed/applicable denominators and incompleteness
produce explicit cautions. The inventory/assessment procedures are unchanged
from Build 1. Mapping coverage is not regulatory compliance. Real environment
validation, external scheduling, and platform deployment remain separate
activities.
