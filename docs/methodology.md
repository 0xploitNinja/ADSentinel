# ADSentinel Assessment Methodology

## Overview

ADSentinel follows a structured, repeatable security
assessment methodology to evaluate Active Directory
security controls against configurable baselines.

The methodology separates technical configuration
reviews, governance assessments, risk classification,
and compliance mapping.

## Assessment Workflow

```mermaid
flowchart TD
    A[Configuration Import] --> B[Schema Validation]
    B --> C[Baseline Selection]
    C --> D[Security Control Assessment]
    D --> E[Status Classification]
    E --> F[Assessment Metrics]
    F --> G[Compliance Mapping]
    G --> H[Report Generation]
```

## Assessment Methods

### Configuration Review

Evaluates supplied technical configuration values
against defined security baseline requirements.

Examples include:

- Password policy requirements.
- Account lockout configuration.
- Authentication security settings.
- Domain controller hardening.
- Security logging configuration.

### Manual Attestation

Evaluates supplied governance declarations accompanied
by supporting evidence references.

Examples include:

- Periodic access reviews.
- Privileged access authorization.
- Service account governance.
- Group Policy change authorization.
- Backup and recovery governance.

Evidence references provide traceability but do not
independently establish evidence authenticity.

## Assessment Status Classification

| Status | Description |
|---|---|
| Pass | Supplied information meets the configured requirement |
| Fail | Supplied information does not meet the requirement |
| Not Assessed | Required information or evidence is missing |
| Not Applicable | Control is excluded under the selected baseline |
| Error | Assessment could not be completed correctly |

Missing evidence must never be interpreted as a
successful security assessment.

## Risk Classification

| Severity | General Interpretation |
|---|---|
| Critical | Potentially severe security exposure requiring urgent review |
| High | Significant security weakness requiring prioritized remediation |
| Medium | Security weakness requiring planned remediation |
| Low | Limited security weakness or hardening opportunity |
| Informational | Security observation or assessment information |

Severity classifications are predefined at the control
level and should be contextualized against business
impact, asset criticality, and organizational risk.

They do not represent dynamically calculated CVSS scores.

## Assessment Metrics

### Control Pass Rate

Measures the percentage of assessed controls that passed.

Formula:

    Control Pass Rate = (Passed / Assessed) * 100

Assessed controls include Pass and Fail statuses.

### Assessment Completeness

Measures the proportion of applicable controls that
have been successfully assessed.

Formula:

    Completeness = (Assessed / Applicable) * 100

Not Applicable controls are excluded from the denominator.

### Compliance Mapping Coverage

Measures the proportion of reported control identifiers
associated with framework references.

Formula:

    Mapping Coverage = (Mapped Controls / Total Controls) * 100

Mapping coverage does not establish framework compliance.

Metrics with a zero denominator are reported as unavailable.

## Assessment Example

Consider an assessment containing 50 security controls:

| Status | Count |
|---|---:|
| Pass | 35 |
| Fail | 5 |
| Not Assessed | 9 |
| Not Applicable | 1 |
| Error | 0 |
| Total | 50 |

The resulting metrics are:

- Assessed controls: 40
- Applicable controls: 49
- Control pass rate: 87.50%
- Assessment completeness: 81.63%
- Assessment status: Incomplete

A high control pass rate must not be interpreted
as evidence of complete assessment coverage.

## Finding Structure

Each security finding contains:

- Unique control identifier.
- Security control title.
- Assessment category.
- Severity classification.
- Assessment status.
- Assessment method.
- Observed configuration value.
- Expected configuration value.
- Evidence reference, where applicable.
- Security impact.
- Remediation recommendations.
- Verification guidance.
- Compliance references.

## Remediation and Verification

Failed controls include remediation recommendations
intended to support security hardening.

Verification guidance describes how the relevant
security requirement should be reassessed.

ADSentinel does not automatically modify configurations
or implement remediation changes.

## Compliance Alignment

The current compliance catalog contains draft supporting
references to NIST SP 800-53 Rev. 5.

Compliance references are maintained independently
from assessment logic.

Framework mappings do not influence control statuses,
severity classifications, or assessment scores.

## Methodology Limitations

- Assessment accuracy depends on supplied information.
- Evidence authenticity is not independently verified.
- Live Active Directory configuration is not collected.
- Security controls are evaluated against selected baselines.
- Severity requires organizational risk contextualization.
- Compliance mappings require independent review.
- Results do not constitute a penetration test or certification.

## Author

0xploitNinja
