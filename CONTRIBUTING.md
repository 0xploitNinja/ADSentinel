# Contributing to ADSentinel

Contributions to ADSentinel are welcome, including
security controls, bug fixes, documentation improvements,
compliance mappings, and automated tests.

## Development Environment

Create and activate a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install development dependencies:

```bash
pip install -e ".[dev]"
```

## Contribution Workflow

1. Fork the repository.
2. Create a dedicated feature branch.
3. Implement and document your changes.
4. Add relevant automated tests.
5. Run linting and regression tests.
6. Submit a pull request.

## Coding Standards

- Follow Python coding conventions.
- Use descriptive variable and function names.
- Include type annotations where appropriate.
- Maintain separation of concerns.
- Avoid unnecessary dependencies.
- Preserve backward compatibility where practical.
- Follow secure coding practices.

## Adding Security Controls

New security controls should include:

- A unique ADSentinel control identifier.
- A descriptive security control title.
- An appropriate assessment category.
- A justified severity classification.
- Clearly defined assessment requirements.
- Configurable baseline requirements where applicable.
- Security impact descriptions.
- Actionable remediation recommendations.
- Verification guidance.
- Relevant automated tests.

New assessment modules must implement the AuditModule
interface and be registered through the module registry.

## Assessment Integrity

Contributions must preserve the distinction between:

- Pass
- Fail
- Not Assessed
- Not Applicable
- Error

Missing configuration information or governance evidence
must not be classified as a successful assessment.

Assessment modules must remain non-destructive and
operate within the authorized assessment scope.

## Compliance Mapping Contributions

New compliance mappings must include:

- Framework name and version.
- Valid framework control identifier.
- Accurate control description.
- Appropriate mapping relationship.
- Authoritative source reference.

Contributors should distinguish supporting relationships
from direct assessment relationships.

Compliance mappings must not imply organizational
certification or complete regulatory compliance.

## Testing Requirements

Run linting:

```bash
ruff check adsentinel/ tests/ scripts/
```

Run automated tests:

```bash
pytest -q
```

Measure test coverage:

```bash
pytest --cov=adsentinel \
       --cov-branch \
       --cov-report=term-missing
```

New security controls should include tests covering
applicable successful, failed, missing, and invalid
configuration scenarios.

## Documentation Requirements

Update relevant documentation whenever assessment
behavior or CLI functionality changes.

Regenerate the security control inventory when
assessment controls are added or modified:

```bash
python scripts/generate_control_inventory.py
```

## Sensitive Data

All contributed test fixtures and examples must use
synthetic or appropriately sanitized data.

Do not commit:

- Credentials or authentication secrets.
- Production configuration exports.
- Confidential assessment reports.
- Internal infrastructure information.
- Proprietary organizational source code.

## Pull Request Requirements

Pull requests should describe:

- Purpose of the change.
- Affected components.
- Security implications.
- Testing performed.
- Documentation updates.
- Known limitations.

## Security Vulnerabilities

For vulnerabilities affecting ADSentinel itself,
refer to SECURITY.md.

## Maintainer

0xploitNinja
