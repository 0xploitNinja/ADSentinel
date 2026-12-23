import pytest
from pydantic import ValidationError

from adsentinel.collectors.controller_identity import (
    DomainControllerIdentity,
)
from adsentinel.collectors.evidence_scope import ScopeType

DOMAIN = "lab.example.com"
CONTROLLER = "dc01.lab.example.com"


def test_valid_controller_identity():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    assert identity.domain == DOMAIN
    assert identity.fqdn == CONTROLLER


def test_hostname_property():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    assert identity.hostname == "dc01"


def test_identity_key():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    assert identity.identity_key == (
        DOMAIN,
        CONTROLLER,
    )


def test_case_normalization():
    identity = DomainControllerIdentity(
        domain=DOMAIN.upper(),
        fqdn=CONTROLLER.upper(),
    )

    assert identity.domain == DOMAIN
    assert identity.fqdn == CONTROLLER


def test_mixed_case_normalization():
    identity = DomainControllerIdentity(
        domain="Lab.Example.COM",
        fqdn="DC01.Lab.Example.COM",
    )

    assert identity.identity_key == (
        DOMAIN,
        CONTROLLER,
    )


def test_evidence_scope_conversion():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    scope = identity.to_evidence_scope()

    assert scope.scope_type == ScopeType.DOMAIN_CONTROLLER
    assert scope.domain == DOMAIN
    assert scope.controller_id == CONTROLLER

    assert scope.scope_key == (
        "domain_controller",
        DOMAIN,
        CONTROLLER,
    )


@pytest.mark.parametrize(
    "hostname",
    (
        "dc01",
        "dc-01",
        "dc123",
        "a",
        "a" * 63,
    ),
)
def test_valid_hostname_labels(hostname):
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=f"{hostname}.{DOMAIN}",
    )

    assert identity.hostname == hostname


@pytest.mark.parametrize(
    "domain",
    (
        "",
        " ",
        "localhost",
        ".lab.example.com",
        "lab.example.com.",
        "lab..example.com",
        "-lab.example.com",
        "lab-.example.com",
        "lab_example.com",
        "lab example.com",
        " lab.example.com",
        "lab.example.com ",
        "a" * 64 + ".example.com",
        "a" * 254,
    ),
)
def test_invalid_domain_names(domain):
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=domain,
            fqdn=CONTROLLER,
        )


@pytest.mark.parametrize(
    "fqdn",
    (
        "",
        " ",
        "dc01",
        ".dc01.lab.example.com",
        "dc01.lab.example.com.",
        "dc01..lab.example.com",
        "-dc01.lab.example.com",
        "dc01-.lab.example.com",
        "dc_01.lab.example.com",
        "dc 01.lab.example.com",
        " dc01.lab.example.com",
        "dc01.lab.example.com ",
        "a" * 64 + ".lab.example.com",
        "a" * 254,
    ),
)
def test_invalid_controller_names(fqdn):
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=DOMAIN,
            fqdn=fqdn,
        )


@pytest.mark.parametrize(
    "fqdn",
    (
        "dc01.other.example.com",
        "dc01.example.com",
        "dc01.notlab.example.com",
        "dc01.lab.example.com.other.net",
        "lab.example.com",
    ),
)
def test_domain_suffix_mismatch(fqdn):
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=DOMAIN,
            fqdn=fqdn,
        )


def test_nested_dns_namespace():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn="dc01.site.lab.example.com",
    )

    assert identity.hostname == "dc01"


def test_invalid_domain_type():
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=123,
            fqdn=CONTROLLER,
        )


def test_invalid_fqdn_type():
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=DOMAIN,
            fqdn=123,
        )


def test_extra_fields_rejected():
    with pytest.raises(ValidationError):
        DomainControllerIdentity(
            domain=DOMAIN,
            fqdn=CONTROLLER,
            unexpected=True,
        )


def test_identity_is_frozen():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    with pytest.raises(ValidationError):
        identity.fqdn = "dc02.lab.example.com"


def test_json_roundtrip():
    identity = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    restored = DomainControllerIdentity.model_validate_json(
        identity.model_dump_json()
    )

    assert restored == identity
    assert restored.identity_key == identity.identity_key


def test_independent_controller_identities():
    first = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    second = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn="dc02.lab.example.com",
    )

    assert first.identity_key != second.identity_key


def test_equivalent_case_insensitive_identities():
    first = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    second = DomainControllerIdentity(
        domain=DOMAIN.upper(),
        fqdn=CONTROLLER.upper(),
    )

    assert first == second
    assert first.identity_key == second.identity_key


def test_independent_domain_identities():
    first = DomainControllerIdentity(
        domain=DOMAIN,
        fqdn=CONTROLLER,
    )

    second = DomainControllerIdentity(
        domain="other.example.com",
        fqdn="dc01.other.example.com",
    )

    assert first.identity_key != second.identity_key


def test_evidence_scope_identity_consistency():
    identity = DomainControllerIdentity(
        domain=DOMAIN.upper(),
        fqdn=CONTROLLER.upper(),
    )

    scope = identity.to_evidence_scope()

    assert scope.scope_key[1:] == identity.identity_key
