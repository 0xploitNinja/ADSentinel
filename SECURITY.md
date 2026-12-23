# Security Policy

## Supported Versions

Security fixes are intended for the latest maintained
release of ADSentinel.

| Version | Status |
|---|---|
| 0.1.x | Current development version |

Formal long-term support commitments have not yet
been established.

## Reporting a Vulnerability

If you discover a security vulnerability in ADSentinel,
please report it privately through GitHub Private
Vulnerability Reporting, once enabled on the repository.

Please avoid publicly disclosing vulnerability details
before coordinated remediation.

## Reporting Requirements

Include the following information where applicable:

- Affected ADSentinel version.
- Description of the vulnerability.
- Affected component.
- Steps to reproduce using synthetic data.
- Potential security impact.
- Suggested remediation.

## Vulnerability Scope

This security policy covers vulnerabilities affecting
ADSentinel itself, including:

- Input validation and configuration processing.
- Assessment engine and security control logic.
- HTML and JSON report generation.
- Compliance catalog processing.
- Dependency and supply chain security.
- Distribution package integrity.
- Sensitive information exposure.

## Responsible Disclosure

Security reports will be reviewed based on their
technical validity, severity, and potential impact.

Reporters are encouraged to allow reasonable time
for investigation and remediation before disclosure.

## Sensitive Data Protection

Do not include the following in vulnerability reports:

- Production Active Directory configurations.
- Credentials or authentication secrets.
- Confidential assessment reports.
- Personally identifiable information.
- Internal organizational infrastructure details.

Use synthetic configuration data whenever possible.

## Security Assessment Boundaries

ADSentinel is designed for authorized, offline,
and non-destructive security assessments.

The framework does not perform exploitation,
modify domain configurations, or independently
verify the authenticity of supplied evidence.

## Security Design

ADSentinel incorporates:

- Strict configuration schema validation.
- Input file size restrictions.
- HTML automatic escaping.
- Restrictive Content Security Policy.
- Report overwrite prevention.
- Sanitized error handling.
- Automated security regression testing.

## Maintainer

0xploitNinja

## Local posture history (Build 2)

The history workflow stores aggregate assessment metrics in operator-controlled
local SQLite files and optional CSV exports. Do not place these files in a
shared or untrusted directory or commit them to source control. POSIX history
databases require owner-only permissions; on other platforms use equivalent
file ACLs. Profile labels must be non-sensitive. Fingerprints do not anonymize
environment identities. Database files are not encrypted or tamper-evident;
apply organizational storage encryption, backup and retention controls.
