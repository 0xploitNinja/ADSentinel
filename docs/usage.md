# ADSentinel Usage Guide

## Command-Line Interface

Display available commands:

```bash
adsentinel --help
```

Display project information:

```bash
adsentinel info
```

Display the installed version:

```bash
adsentinel version
```

Display assessment options:

```bash
adsentinel audit --help
```

## Assessment Options

| Option | Description |
|---|---|
| --config, -c | Offline JSON configuration file |
| --baseline, -b | Custom security baseline |
| --output, -o | JSON or HTML report destination |
| --fail-on-findings | Return exit code 1 for failed controls |
| --require-complete | Return exit code 3 for incomplete assessments |

## Basic Security Assessment

Run an assessment using the bundled synthetic configuration:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json
```

## Custom Security Baseline

Evaluate configuration data against a selected baseline:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --baseline baselines/default.json
```

## HTML Reporting

Generate an interactive HTML assessment report:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --baseline baselines/default.json \
    --output reports/assessment.html
```

The HTML report includes:

- Executive security summary.
- Assessment completeness.
- Control pass rate.
- Failed controls by severity.
- Security domain summaries.
- Assessment methodology.
- Compliance mapping coverage.
- Detailed security findings.
- Remediation and verification guidance.
- Interactive finding filters.

## JSON Reporting

Generate a machine-readable assessment report:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --output reports/assessment.json
```

JSON reports can be consumed by external reporting,
security automation, and assessment workflows.

## Strict Assessment Mode

Require complete assessment coverage and enforce
failed control detection:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --baseline baselines/default.json \
    --require-complete \
    --fail-on-findings
```

## Exit Codes

| Code | Description |
|---|---|
| 0 | No triggered assessment failure condition |
| 1 | Failed controls with failure enforcement enabled |
| 2 | Import, execution, or reporting error |
| 3 | Incomplete assessment with completeness enforcement |

Exit code precedence is 2, followed by 3, followed by 1.

An exit code of 0 does not necessarily mean that all
security controls passed unless the appropriate
enforcement options were enabled.

## Scoped Assessment from Supplied Evidence

```bash
adsentinel assess --config examples/collection_manifest.json
```

This bundled manifest uses synthetic local evidence. It is intentionally
incomplete and does not perform network collection. Real evidence should
be supplied by authorized administrators, protected appropriately, and
kept outside source control.

## Incomplete Assessments

Missing configuration values or required governance
evidence are reported as Not Assessed.

ADSentinel calculates assessment completeness separately
from the control pass rate.

This prevents missing evidence from being silently
treated as successful assessment results.

## Compliance Mapping

The default compliance catalog is automatically loaded
during CLI assessments.

Compliance references provide supporting relationships
between ADSentinel controls and external frameworks.

Mapping coverage does not establish organizational
or regulatory compliance.

## Report Protection

ADSentinel prevents accidental overwriting of existing
assessment reports.

Use unique report filenames for repeated assessments:

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --output "reports/assessment-$(date +%s).html"
```

The timestamp example uses a Unix-compatible shell.

## Responsible Data Handling

- Assess only authorized configuration data.
- Protect generated reports from unauthorized access.
- Do not commit production configuration exports.
- Do not publish sensitive assessment evidence.
- Use synthetic data for demonstrations and testing.

## Author

0xploitNinja

## Recurring posture assessment

Build 2 provides `adsentinel history record`, `history list`, `history compare`,
and `history export`. See [Recurring offline posture assessments](posture_history.md)
for a synthetic demonstration and instructions using authorized local evidence.
