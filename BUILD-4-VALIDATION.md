# Build 4 validation — v0.4.0

## Inventory

- 150 unique control identifiers, 19 registered modules.
- 149 configuration observation fields.
- 127 manual attestations; 23 configuration-review controls.
- 137 domain-classified controls; 13 domain-controller-classified controls.
- The original 87 control definitions, historical fixtures and 273 draft
  compliance associations are retained. The 63 new controls have no
  reviewed framework mappings. Mapping coverage is 87/150 (58%).
- Older evidence is not treated as passing evidence for newly added controls.

## Source regression

| Check | Python 3.12.16 | Python 3.13.5 |
|---|---:|---:|
| Tests | 4,136 passed | 4,136 passed |
| Combined statement/branch coverage (application) | 98.13% | 98.13% |
| Warnings | 0 | 0 |

The count includes 570 new tests covering all 63 added fields, evidence and
baseline decisions, strict schema, scope applicability, fixture preservation,
complete normalization and mapping boundaries. Ruff passed. Existing
assertions were updated for the expanded counts and their denominators;
historical evidence was not rewritten.

The new modules review authorized, supplied governance attestations rather
than independently validating live directory configuration. This is a
synthetic-test validated offline release candidate, not production validation
or a compliance certification. No live directory access, exploitation,
automated attack-path discovery or remote deployment was performed.

Installed-package acceptance results are included in the full release bundle
at release/ACCEPTANCE-RESULTS.md.
