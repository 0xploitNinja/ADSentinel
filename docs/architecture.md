# ADSentinel Architecture

## Overview

ADSentinel follows a modular architecture that separates
configuration validation, security assessment, compliance
mapping, and report generation.

Each assessment module operates independently, allowing
new security controls to be introduced without redesigning
the core assessment engine.

## Architecture Diagram

```mermaid
flowchart TD
    A[Offline JSON Configuration] --> B[Configuration Importer]
    C[Custom Security Baseline] --> D[Baseline Importer]
    B --> E[Assessment Engine]
    D --> E
    F[Module Registry] --> E
    E --> G[Security Assessment Modules]
    G --> H[Assessment Results]
    I[Compliance Catalog] --> J[Compliance Mapper]
    H --> J
    J --> K[CLI Output]
    J --> L[JSON Report]
    J --> M[Interactive HTML Report]
```

## Core Components

| Component | Responsibility |
|---|---|
| core/models.py | Assessment and finding data models |
| core/configuration.py | Configuration schema validation |
| core/baseline.py | Security baseline definitions |
| core/engine.py | Assessment orchestration |
| core/registry.py | Security module registration |
| core/governance.py | Governance attestation evaluation |
| core/evaluation.py | Configuration evaluation |
| collectors/ | Offline configuration and baseline import |
| modules/ | Independent security assessment modules |
| compliance/ | Framework mapping and reference management |
| reporting/ | JSON and HTML report generation |
| cli.py | Command-line interface |

## Design Principles

- Separation of concerns.
- Modular and extensible assessment architecture.
- Strict input validation.
- Configurable security requirements.
- Consistent assessment results.
- Explicit handling of missing evidence.
- Non-destructive offline operation.
- Independently testable assessment modules.

## Security by Design

ADSentinel incorporates the following security controls
within its own architecture:

- Strict Pydantic schema validation.
- Input file size restrictions.
- Report overwrite prevention.
- HTML output escaping.
- Hash-based Content Security Policy.
- Self-contained HTML reporting.
- Sanitized input processing errors.
- Independent assessment module error handling.

## Trust Boundaries

Configuration files, security baselines, and compliance
catalogs are treated as untrusted inputs.

Manual attestations require evidence references, but
the authenticity of referenced evidence is not
independently verified.

Generated assessment reports may contain sensitive
configuration information and must be protected accordingly.

## Extensibility

New assessment modules implement the AuditModule
interface and are registered through the module registry.

Compliance references are maintained separately from
assessment logic, allowing framework mappings to evolve
without changing individual security control evaluations.

## Current Architecture Scope

The current implementation operates on offline configuration
data and manual attestations.

Live Active Directory collection, continuous monitoring,
and external security platform integrations are not
implemented in the current version.

## Author

0xploitNinja
