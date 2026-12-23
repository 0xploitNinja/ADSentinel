# ADSentinel

### Active Directory Security Posture Management Framework

**By: 0xploitNinja**

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/Tests-4262%20passed-brightgreen)
![Controls](https://img.shields.io/badge/Security%20Controls-64%2B-blue)
![Frameworks](https://img.shields.io/badge/Compliance-5%20Frameworks-blueviolet)
![Version](https://img.shields.io/badge/Version-1.4.0-orange)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Overview

ADSentinel is an open-source Active Directory security assessment and audit framework that performs **BloodHound-style LDAP enumeration**, evaluates 64+ security controls, maps findings to 5 compliance frameworks, and generates professional HTML reports with actionable remediation.

Unlike traditional AD scanners that only identify issues, ADSentinel tells you **exactly what's wrong, why it matters, and how to fix it** — with PowerShell commands ready to copy-paste.

## Screenshots

### Executive Summary
Score ring, severity distribution, and compliance overview at a glance.

![Executive Summary](docs/screenshots/executive-summary.png)

### Compliance Mapping
Multi-framework mapping across NIST, ISO, PCI DSS, CIS, and SOC 2.

![Compliance Mapping](docs/screenshots/compliance-mapping.png)

### Detailed Findings
Interactive findings with search, filters, affected objects tables, and step-by-step remediation.

![Detailed Findings](docs/screenshots/detailed-findings.png)

## Key Features

- **Live LDAP Enumeration** — Collects users, groups, computers, GPOs, OUs, trusts, ADCS templates, and Enterprise CAs directly from Active Directory (like BloodHound/SharpHound).
- **64+ Security Controls** — Password policy, lockout, Kerberos (Kerberoasting/AS-REP), delegation abuse, privileged group sprawl, LAPS deployment, stale accounts, ADCS ESC1-ESC8, trust security, and more.
- **5 Compliance Frameworks** — Automated mapping to NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, PCI DSS v4.0.1, CIS Controls v8.1, and SOC 2 Type II.
- **Affected Objects Evidence** — Every finding shows the exact accounts, computers, SPNs, or groups that need fixing.
- **Professional HTML Reports** — Interactive dark-themed reports with score ring, severity bar, clickable navigation, search/filter, accordion findings, and compliance chips.
- **Detailed Remediation** — Every finding includes: why it failed, what should be in place, and step-by-step fix with PowerShell commands.
- **N/A Detection** — Services that don't exist (e.g., ADCS) are automatically marked Not Applicable instead of Failed.
- **Offline Mode** — Also supports offline assessment from JSON configuration files.
- **4,262 Automated Tests** — Comprehensive test suite for reliability.

## Security Coverage

### Live Enumeration Controls

| Module | Controls | What It Detects |
|---|---:|---|
| Stale Account Analysis | 3 | Inactive (90d), dormant (180d), never-used accounts |
| Kerberos Attack Surface | 2 | Kerberoastable SPNs, AS-REP roastable accounts |
| Delegation Security | 2 | Unconstrained delegation, constrained delegation to DCs |
| Privileged Group Analysis | 2+ | Excessive Domain Admins, nested groups in privileged groups |
| Password Hygiene | 3 | Password never expires, not required, credentials in descriptions |
| ADCS Security (ESC1-ESC8) | 11 | ESC1-ESC8, weak crypto, long validity, broad enrollment, CA audit |
| Trust Security | 4+ | SID filtering, TGT delegation, selective auth, RC4 encryption |
| Computer Hygiene | 3 | Stale computers, missing LAPS, unsupported OS |

### Policy Controls

| Module | Controls |
|---|---:|
| Password Policy | 4 |
| Account Lockout | 3 |
| Password Lifecycle | 3 |
| Service Account Security | 5 |
| Authentication Security | 6 |
| Group Policy Governance | 15 |
| Audit and Logging | 4 |
| And more... | ... |

## Quick Start

### Requirements

- Python 3.11+
- Network access to a Domain Controller (LDAP port 389 or LDAPS port 636)
- Domain user credentials (read-only access is sufficient)

### Installation

```bash
git clone https://github.com/0xploitNinja/ADSentinel.git
cd ADSentinel
python3 -m venv venv
source venv/bin/activate
pip install ldap3
pip install -e ".[enumerate]"
```

### Run a Live Assessment

```bash
adsentinel enumerate \
    --server <DC_IP_OR_HOSTNAME> \
    --domain <DOMAIN_FQDN> \
    --username "<DOMAIN>\\<username>" \
    --port 389 --no-ssl \
    --output results/enumeration.json \
    --report results/assessment.html
```

### Authentication Options

```bash
# Interactive password prompt (safest)
adsentinel enumerate -s dc01.corp.com -d corp.com -u "corp\\admin" ...

# CLI flag (use single quotes for special characters)
adsentinel enumerate -s dc01.corp.com -d corp.com -u "corp\\admin" -p 'P@ssw0rd' ...

# Environment variable (good for scripts/cronjobs)
export ADSENTINEL_LDAP_PASSWORD='P@ssw0rd'
adsentinel enumerate -s dc01.corp.com -d corp.com -u "corp\\admin" ...
```

### Connection Options

| Flag | Description |
|---|---|
| `--server`, `-s` | Domain controller hostname or IP |
| `--domain`, `-d` | Target AD domain FQDN |
| `--username`, `-u` | Bind account (DOMAIN\\user or user@domain) |
| `--password`, `-p` | LDAP bind password |
| `--port` | LDAP port (389 for plain, 636 for LDAPS) |
| `--ssl / --no-ssl` | Use LDAPS (default: true) |
| `--start-tls` | Use StartTLS instead of LDAPS |
| `--output`, `-o` | Export enumeration results to JSON |
| `--report`, `-r` | Export HTML or JSON assessment report |
| `--baseline`, `-b` | Custom JSON security baseline |
| `--skip-acls` | Skip ACL enumeration |
| `--skip-adcs` | Skip ADCS template enumeration |

### Offline Assessment

```bash
adsentinel audit \
    --config tests/fixtures/expanded_assurance_configuration.json \
    --output reports/assessment.html
```

## Compliance Frameworks

| Framework | Mapped Controls | Standard |
|---|---:|---|
| NIST SP 800-53 Rev. 5 | 46 | US Federal cybersecurity |
| ISO/IEC 27001:2022 | 43 | International information security |
| SOC 2 Type II | 34 | AICPA Trust Service Criteria |
| PCI DSS v4.0.1 | 32 | Payment card industry |
| CIS Controls v8.1 | 7 | Center for Internet Security |

Mapping coverage represents supporting relationships and does not establish regulatory compliance. Draft mappings require independent review.

## Architecture

```mermaid
flowchart TD
    A[Domain Controller] -->|LDAP/LDAPS| B[LDAP Collector]
    B --> C[Enumeration Result]
    C --> D[Policy Collector]
    D --> E[Domain Configuration]
    E --> F[Policy Controls - 34 Technical]
    C --> G[Enumeration Controls - 30]
    F --> H[Combined Findings]
    G --> H
    H --> I[Compliance Mapper]
    I --> J[Enriched Findings]
    J --> K[HTML Report]
    J --> L[JSON Report]
    J --> M[CLI Output]
```

## Supported Environments

| Environment | Support |
|---|---|
| Windows Server AD DS (on-prem) | Full |
| AD DS on IaaS (AWS, Azure VM, GCP) | Full |
| Azure AD Domain Services | Partial (managed restrictions) |
| Microsoft Entra ID (Azure AD) | Not supported (requires Graph API) |

## Development

```bash
pip install -e ".[dev]"

# Lint
ruff check adsentinel/ tests/

# Run tests
pytest -q

# Coverage
pytest --cov=adsentinel --cov-branch --cov-report=term-missing
```

## Exit Codes

| Code | Description |
|---|---|
| 0 | Assessment completed successfully |
| 1 | Failed controls with failure enforcement enabled |
| 2 | Import, execution, or reporting error |
| 3 | Incomplete assessment with completeness enforcement |

## Roadmap

- [ ] Passwordless authentication (Kerberos keytab) for cronjob scheduling
- [ ] Technical GPO checks (orphaned, empty, permission sprawl)
- [ ] Well-known SID-based group detection (non-English AD support)
- [ ] Entra ID / Microsoft Graph API module
- [ ] Attack path visualization
- [ ] Delta reporting (compare assessments over time)

## Responsible Use

Use ADSentinel only on Active Directory environments you are authorized to assess. The tool performs read-only LDAP queries and does not modify any domain settings.

## Documentation

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) | Framework architecture and design |
| [Installation](docs/installation.md) | Installation and development setup |
| [Usage Guide](docs/usage.md) | CLI commands and assessment workflows |
| [Security Controls](docs/controls.md) | Complete security control inventory |
| [Compliance Mapping](docs/compliance.md) | Framework mappings and limitations |
| [Security Policy](SECURITY.md) | Responsible vulnerability disclosure |
| [Contributing](CONTRIBUTING.md) | Contribution guidelines |
| [Changelog](CHANGELOG.md) | Project release history |

## Contributing

Contributions are welcome. Please review the [contribution guidelines](CONTRIBUTING.md) before submitting changes.

## License

ADSentinel is released under the [MIT License](LICENSE).

Copyright (c) 2026 0xploitNinja.

## Author

**0xploitNinja**

- GitHub: [https://github.com/0xploitNinja](https://github.com/0xploitNinja)
- Portfolio: [https://0xploitninja.github.io/ShammasQazi/](https://0xploitninja.github.io/ShammasQazi/)

## Limitations

- Only assesses on-premises Active Directory Domain Services (AD DS) via LDAP. Does not support Microsoft Entra ID (Azure AD).
- Requires a domain user account with read access. Some checks (ACLs, sessions) need elevated privileges.
- Privileged group detection uses English group names (Domain Admins, Enterprise Admins). Non-English AD environments may miss these.
- ADCS checks depend on LDAP-visible attributes. Some CA-level settings (ESC6, ESC7) require registry access on the CA server.
- Large environments (50k+ objects) may need paging limits to avoid memory issues.
- Compliance mappings are draft and require independent review. Mapping coverage does not establish regulatory compliance.
- GPO content is not parsed from SYSVOL. Only GPO links and metadata are assessed.
- The tool performs read-only LDAP queries. It does not exploit vulnerabilities or modify AD.
