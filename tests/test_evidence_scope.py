import pytest
from pydantic import ValidationError

from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)

DOMAIN = "lab.example.com"
CONTROLLER = "dc01.lab.example.com"


def test_domain_scope():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )

    assert scope.scope_type == ScopeType.DOMAIN
    assert scope.domain == DOMAIN
    assert scope.controller_id is None


def test_controller_scope():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=CONTROLLER,
    )

    assert scope.controller_id == CONTROLLER


def test_unknown_scope():
    scope = EvidenceScope(
        scope_type=ScopeType.UNKNOWN,
        domain=DOMAIN,
    )

    assert scope.scope_type == ScopeType.UNKNOWN
    assert scope.controller_id is None


def test_domain_scope_key():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )

    assert scope.scope_key == (
        "domain",
        DOMAIN,
        None,
    )


def test_controller_scope_key():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=CONTROLLER,
    )

    assert scope.scope_key == (
        "domain_controller",
        DOMAIN,
        CONTROLLER,
    )


def test_unknown_scope_key():
    scope = EvidenceScope(
        scope_type=ScopeType.UNKNOWN,
        domain=DOMAIN,
    )

    assert scope.scope_key == (
        "unknown",
        DOMAIN,
        None,
    )


def test_scope_key_case_normalization():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN.upper(),
        controller_id=CONTROLLER.upper(),
    )

    assert scope.scope_key == (
        "domain_controller",
        DOMAIN,
        CONTROLLER,
    )


def test_controller_identity_required():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
        )


@pytest.mark.parametrize(
    "scope_type",
    (
        ScopeType.DOMAIN,
        ScopeType.UNKNOWN,
    ),
)
def test_unexpected_controller_identity(scope_type):
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=scope_type,
            domain=DOMAIN,
            controller_id=CONTROLLER,
        )


@pytest.mark.parametrize(
    "domain",
    (
        "",
        " ",
        "\t",
        "\n",
        " lab.example.com",
        "lab.example.com ",
        "a" * 254,
    ),
)
def test_invalid_domain(domain):
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=domain,
        )


@pytest.mark.parametrize(
    "controller_id",
    (
        "",
        " ",
        "\t",
        "\n",
        " dc01.lab.example.com",
        "dc01.lab.example.com ",
        "a" * 254,
    ),
)
def test_invalid_controller_identity(controller_id):
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
            controller_id=controller_id,
        )


def test_invalid_scope_type():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type="invalid",
            domain=DOMAIN,
        )


def test_strict_scope_type_validation():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type="domain",
            domain=DOMAIN,
        )


def test_invalid_domain_type():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=123,
        )


def test_invalid_controller_type():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN_CONTROLLER,
            domain=DOMAIN,
            controller_id=123,
        )


def test_extra_fields_rejected():
    with pytest.raises(ValidationError):
        EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=DOMAIN,
            unexpected=True,
        )


def test_scope_is_frozen():
    scope = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )

    with pytest.raises(ValidationError):
        scope.domain = "different.example.com"


@pytest.mark.parametrize(
    "scope_type,controller_id",
    (
        (ScopeType.DOMAIN, None),
        (ScopeType.DOMAIN_CONTROLLER, CONTROLLER),
        (ScopeType.UNKNOWN, None),
    ),
)
def test_json_roundtrip(scope_type, controller_id):
    scope = EvidenceScope(
        scope_type=scope_type,
        domain=DOMAIN,
        controller_id=controller_id,
    )

    restored = EvidenceScope.model_validate_json(
        scope.model_dump_json()
    )

    assert restored == scope
    assert restored.scope_key == scope.scope_key


def test_independent_controller_scope_keys():
    first = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id=CONTROLLER,
    )

    second = EvidenceScope(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        domain=DOMAIN,
        controller_id="dc02.lab.example.com",
    )

    assert first.scope_key != second.scope_key


def test_independent_domain_scope_keys():
    first = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )

    second = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain="different.example.com",
    )

    assert first.scope_key != second.scope_key


def test_scope_type_isolation():
    domain = EvidenceScope(
        scope_type=ScopeType.DOMAIN,
        domain=DOMAIN,
    )

    unknown = EvidenceScope(
        scope_type=ScopeType.UNKNOWN,
        domain=DOMAIN,
    )

    assert domain.scope_key != unknown.scope_key
