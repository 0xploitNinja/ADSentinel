# Changelog

All notable changes to ADSentinel will be documented
in this file.

The project follows the Keep a Changelog format and
uses Semantic Versioning.

## [1.4.0] - 2026-12-23

### Added — Live LDAP Enumeration

- **BloodHound-style LDAP data collection** — enumerate users, groups, computers, GPOs, OUs, trusts, ADCS templates, and Enterprise CAs directly from Active Directory.
- **30+ enumeration-based security controls** — Kerberoasting, AS-REP roasting, unconstrained/constrained delegation, privileged group sprawl, LAPS deployment, stale/dormant/never-used accounts, password hygiene, trust security.
- **ADCS ESC1-ESC8 audit** — comprehensive certificate services security checks covering all known escalation paths, weak crypto, long validity, broad enrollment, CA audit logging.
- **Per-trust security findings** — SID filtering, TGT delegation, selective authentication, RC4 encryption checked individually per trust.
- **Affected objects evidence tables** — every finding shows the exact accounts, computers, SPNs, or groups that need fixing.
- **SOC 2 Type II compliance mapping** — 53 control mappings to AICPA Trust Service Criteria (CC6.1-CC9.1).
- **5 compliance frameworks** — NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, PCI DSS v4.0.1, CIS Controls v8.1, SOC 2 Type II.
- **Professional HTML report** — dark-themed interactive report with score ring, severity distribution bar, clickable navigation, search/filter, accordion findings, compliance chips.
- **Detailed remediation** — every finding includes why it failed, what should be in place, and step-by-step fix with PowerShell commands.
- **N/A detection** — services that don't exist (ADCS, Federation) are automatically marked Not Applicable.
- **`--password` / `-p` CLI flag** — direct password passing for scripted usage.
- **timedelta handling** — proper conversion of ldap3 timedelta objects for lockout/password age attributes.

### Fixed

- PowerShell curly braces in remediation text no longer crash Python's `.format()`.
- Lockout duration and reset counter no longer show as "Not Assessed" (ldap3 timedelta conversion).
- Filter/search JavaScript now targets correct CSS class in redesigned HTML template.
- Trust remediation text correctly matches the specific trust finding (prefix matching fix).

### Changed

- Total controls: 64 (technical only — governance/manual attestation controls excluded from enumerate mode).
- Test suite: 4,262 automated tests passing.
- Scrubbed all internal references from source code for open-source release.

## [0.4.0] - Build 4

- Added 63 offline evidence-based controls across seven new assurance modules.
- Expanded the default inventory to 150 controls, 149 evidence fields and 19 modules.
- Preserved all original identifiers, historical fixtures and previously supplied mappings.
- Updated applicability catalog to 0.6.0-draft; new control requirements are domain-scoped.
- Added 570 focused tests for new controls.

## [0.3.0] - Build 3

- Added a checksummed offline installation bundle for Linux x86-64.
- Added source distribution, release installer, pinned wheelhouse and synthetic acceptance workflow.
- Preserved the 87-control offline assessment inventory and aggregate history.

## [0.2.0] - Build 2

- Added local aggregate snapshot history from explicitly supplied offline manifests.
- Added profile-separated history listing, like-for-like snapshot comparisons and CSV export.
- Added private SQLite persistence, strict aggregate validation and overwrite refusal.

## [0.1.0] - Build 1

- Modular Active Directory security assessment engine.
- 87 security controls across 12 assessment modules.
- Strict configuration schema validation.
- Customizable security baselines.
- Interactive HTML assessment reports.
- Structured JSON assessment reports.
- 273 draft supporting reference associations across NIST, ISO and PCI DSS.
- Automation-friendly CLI exit codes.

## Versioning

ADSentinel uses Semantic Versioning:

- MAJOR: Breaking changes.
- MINOR: Backward-compatible functionality.
- PATCH: Backward-compatible fixes.

## Maintainer

0xploitNinja
