# ADSentinel Compliance Mapping

## Overview

ADSentinel includes a versioned compliance mapping
architecture that associates Active Directory security
controls with recognized security frameworks.

Compliance mappings are maintained independently from
assessment logic, allowing framework references to evolve
without modifying individual security control evaluations.

## Current Framework Coverage

| Framework | Status |
|---|---|
| NIST SP 800-53 Rev. 5 | Draft mappings implemented |
| CIS Controls v8.1 | Planned |
| ISO/IEC 27001:2022 | Draft mappings implemented |
| PCI DSS v4.0.1 | Draft mappings implemented |
| Microsoft Security Baselines | Planned |

## Current Catalog Statistics

| Metric | Value |
|---|---|
| Schema Version | 1.0 |
| Catalog Version | 0.9.0-draft |
| ADSentinel Controls | 150 |
| Mapped Controls | 87 |
| Unmapped Controls | 63 |
| Supporting reference associations | 273 |
| Mapping Coverage | 58% |

| Framework | Mapped controls | Supporting associations |
|---|---:|---:|
| NIST SP 800-53 Rev. 5 | 87 | 113 |
| ISO/IEC 27001:2022 | 87 | 105 |
| PCI DSS v4.0.1 | 52 | 55 |

Build 4 preserves the existing 87 mapped controls and 273 supporting
associations. The 63 additional controls are intentionally unmapped pending
framework review.

The ACL additions reuse existing catalog references as draft supporting
associations. These associations have not been independently reviewed
against the standards and do not establish satisfaction of any requirement.

## Compliance Architecture

```mermaid
flowchart TD
    A[Assessment Results] --> C[Compliance Mapper]
    B[Versioned Compliance Catalog] --> C
    C --> D[Inventory Validation]
    D --> E[Enriched Assessment Results]
    E --> F[CLI Summary]
    E --> G[JSON Report]
    E --> H[HTML Report]
```

## Mapping Relationships

### Direct

Indicates that an ADSentinel control evaluates a specific
aspect of a referenced framework requirement.

### Supporting

Indicates that an ADSentinel control contributes
information or evidence toward a broader framework
requirement.

The current catalog exclusively uses supporting
relationships.

## Mapping Metadata

Each compliance reference contains:

- Framework name.
- Framework control identifier.
- Control description.
- Mapping relationship.
- Source reference.

Mappings are associated with unique ADSentinel control
identifiers.

## Example Mapping

The following illustrates a supporting relationship
between an ADSentinel password policy control and
NIST authenticator management requirements.

| Attribute | Value |
|---|---|
| ADSentinel Control | ADS-PWD-001 |
| Security Objective | Minimum Password Length |
| Framework | NIST SP 800-53 Rev. 5 |
| Framework Control | IA-5 |
| Relationship | Supporting |
| Description | Authenticator Management |

This relationship does not establish satisfaction
of every requirement within NIST IA-5.

## Catalog Location

The default compliance catalog is stored at:

    adsentinel/compliance/catalogs/default.json

## Catalog Validation

ADSentinel validates compliance catalogs through:

- Schema validation.
- Framework identifier validation.
- Mapping relationship validation.
- Duplicate reference detection.
- Assessment control inventory validation.
- Catalog file size restrictions.

Unknown ADSentinel control identifiers are rejected
during CLI compliance initialization.

## Mapping Coverage

Mapping coverage is calculated as:

    Mapping Coverage = (Mapped Controls / Total Controls) * 100

Mapping coverage measures the availability of framework
references for ADSentinel controls.

It does not measure organizational compliance.

## Reporting Integration

Compliance information is available through:

### CLI

Displays mapped controls, mapping coverage, and
catalog version.

### JSON Reports

Includes structured compliance references and
mapping summary information.

### HTML Reports

Includes a compliance mapping dashboard and
individual finding references.

## Official Framework Reference

NIST SP 800-53 Rev. 5:

https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final

## Compliance Limitations

- Current mappings are provisional.
- References require independent review.
- Framework requirements are not exhaustively assessed.
- Mapping coverage does not establish compliance.
- Assessment results depend on supplied information.
- Evidence authenticity is not independently verified.
- ADSentinel does not provide regulatory certification.

## Future Development

Planned improvements include:

- Additional security framework catalogs.
- Independent mapping validation.
- More granular framework cross-references.
- Framework-specific reporting.
- Mapping revision history.

## Author

0xploitNinja
