from collections import Counter
from typing import Optional, Union

import pytest
from pydantic import BaseModel

from adsentinel.collectors.field_inventory import (
    discover_fields,
    get_configuration_inventory,
    unwrap_optional,
)
from adsentinel.core.configuration import DomainConfiguration


@pytest.mark.parametrize("annotation", [bool, int, str])
def test_scalar_annotation_unchanged(annotation):
    assert unwrap_optional(annotation) is annotation


@pytest.mark.parametrize(
    ("annotation", "expected"),
    [
        (bool | None, bool),
        (int | None, int),
        (str | None, str),
        (Optional[int], int),  # noqa: UP045
        (Optional[bool], bool),  # noqa: UP045
    ],
)
def test_optional_annotation_unwrapped(annotation, expected):
    assert unwrap_optional(annotation) is expected


@pytest.mark.parametrize(
    "annotation",
    [
        int | str,
        Union[int, str, None],  # noqa: UP007
    ],
)
def test_multiple_union_types_preserved(annotation):
    assert unwrap_optional(annotation) == annotation


def test_scalar_field_discovery():
    class SyntheticModel(BaseModel):
        enabled: bool
        count: int
        name: str

    assert discover_fields(SyntheticModel) == (
        "count",
        "enabled",
        "name",
    )


def test_optional_field_discovery():
    class SyntheticModel(BaseModel):
        enabled: bool | None = None
        count: int | None = None

    assert discover_fields(SyntheticModel) == (
        "count",
        "enabled",
    )


def test_nested_model_discovery():
    class NestedModel(BaseModel):
        enabled: bool
        count: int

    class SyntheticModel(BaseModel):
        settings: NestedModel

    assert discover_fields(SyntheticModel) == (
        "settings.count",
        "settings.enabled",
    )


def test_optional_nested_model_discovery():
    class NestedModel(BaseModel):
        enabled: bool | None = None

    class SyntheticModel(BaseModel):
        settings: NestedModel | None = None

    assert discover_fields(SyntheticModel) == (
        "settings.enabled",
    )


def test_multiple_nested_levels():
    class InnerModel(BaseModel):
        enabled: bool

    class MiddleModel(BaseModel):
        inner: InnerModel

    class OuterModel(BaseModel):
        middle: MiddleModel

    assert discover_fields(OuterModel) == (
        "middle.inner.enabled",
    )


def test_custom_prefix():
    class SyntheticModel(BaseModel):
        enabled: bool

    assert discover_fields(
        SyntheticModel,
        prefix="configuration",
    ) == ("configuration.enabled",)


def test_metadata_exclusion():
    class SyntheticModel(BaseModel):
        domain: str
        schema_version: str
        enabled: bool

    assert discover_fields(SyntheticModel) == (
        "enabled",
    )


def test_evidence_references_exclusion():
    class SyntheticModel(BaseModel):
        enabled: bool
        evidence_references: dict[str, str]

    assert discover_fields(SyntheticModel) == (
        "enabled",
    )


def test_empty_model():
    class SyntheticModel(BaseModel):
        pass

    assert discover_fields(SyntheticModel) == ()


@pytest.mark.parametrize(
    "annotation",
    [
        float,
        list[str],
        dict[str, str],
        int | str,
    ],
)
def test_unsupported_field_type(annotation):
    class SyntheticModel(BaseModel):
        unsupported: annotation

    with pytest.raises(
        TypeError,
        match="Unsupported configuration field type",
    ):
        discover_fields(SyntheticModel)


def test_unsupported_nested_field():
    class NestedModel(BaseModel):
        unsupported: float

    class SyntheticModel(BaseModel):
        settings: NestedModel

    with pytest.raises(
        TypeError,
        match=r"settings\.unsupported",
    ):
        discover_fields(SyntheticModel)


def test_configuration_inventory_count():
    inventory = get_configuration_inventory()

    assert len(inventory) == 149


def test_configuration_inventory_unique():
    inventory = get_configuration_inventory()

    assert len(inventory) == len(set(inventory))


def test_configuration_inventory_sorted():
    inventory = get_configuration_inventory()

    assert inventory == tuple(sorted(inventory))


def test_configuration_inventory_tuple():
    assert isinstance(
        get_configuration_inventory(),
        tuple,
    )


def test_configuration_inventory_repeatable():
    assert (
        get_configuration_inventory()
        == get_configuration_inventory()
    )


def test_configuration_inventory_matches_schema():
    assert (
        get_configuration_inventory()
        == discover_fields(DomainConfiguration)
    )


def test_configuration_inventory_metadata_excluded():
    inventory = get_configuration_inventory()

    for field in inventory:
        assert "evidence_references" not in field
        assert field != "domain"
        assert field != "schema_version"


def test_configuration_inventory_domain_counts():
    inventory = get_configuration_inventory()

    counts = Counter(
        field.split(".")[0]
        for field in inventory
    )

    assert counts == {
        "dns_governance": 9,
        "federation_governance": 9,
        "directory_recovery": 9,
        "endpoint_governance": 9,
        "change_assurance": 9,
        "incident_readiness": 9,
        "evidence_governance": 9,
        "access_control": 12,
        "account_governance": 8,
        "account_lockout_policy": 3,
        "audit_logging": 4,
        "authentication": 6,
        "certificate_services": 15,
        "domain_controller": 5,
        "group_policy": 15,
        "password_age_policy": 2,
        "password_policy": 4,
        "privileged_access": 7,
        "service_accounts": 5,
    }


@pytest.mark.parametrize(
    "field_path",
    [
        "password_policy.minimum_password_length",
        "account_lockout_policy.lockout_threshold",
        "password_age_policy.maximum_password_age_days",
        "account_governance.ownership_documented",
        "privileged_access.least_privilege_reviewed",
        "service_accounts.managed_service_accounts_adopted",
        "authentication.ldap_signing_enforced",
        "domain_controller.security_patch_compliant",
        "group_policy.gpo_permissions_reviewed",
        "audit_logging.security_log_retention_days",
        "certificate_services.ca_inventory_documented",
        "certificate_services.certificate_templates_reviewed",
        "certificate_services.enrollment_authorization_reviewed",
        "certificate_services.certificate_issuance_policy_reviewed",
        "certificate_services.ca_administrative_access_reviewed",
        "certificate_services.certificate_authentication_policy_reviewed",
        "certificate_services.certificate_mapping_policy_reviewed",
        "certificate_services.enrollment_transport_security_verified",
        "certificate_services.ca_private_key_protection_verified",
        "certificate_services.cryptographic_baseline_verified",
        "certificate_services.certificate_validity_policy_reviewed",
        "certificate_services.certificate_revocation_verified",
        "certificate_services.ca_audit_logging_verified",
        "certificate_services.ca_backup_recovery_verified",
        "certificate_services.certificate_lifecycle_reviewed",
        "access_control.administrative_permissions_separated",
        "access_control.excessive_permissions_remediated",
        "access_control.object_ownership_documented",
        "access_control.ou_permissions_reviewed",
        "access_control.permission_baseline_documented",
        "access_control.permission_baseline_revalidated",
        "access_control.permission_changes_authorized",
        "access_control.permission_changes_monitored",
        "access_control.permission_exceptions_governed",
        "access_control.permission_inheritance_reviewed",
        "access_control.permission_revocation_verified",
        "access_control.sensitive_object_access_reviewed",
    ],
)
def test_expected_configuration_fields(field_path):
    assert field_path in get_configuration_inventory()
