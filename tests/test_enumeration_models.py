"""Tests for the enumeration data models."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from adsentinel.collectors.enumeration.models import (
    ACERightType,
    ACLEntry,
    CertificateTemplate,
    ComputerAccount,
    DomainTrust,
    EnterpriseCA,
    EnumerationResult,
    GPOObject,
    GroupObject,
    GroupScope,
    ObjectType,
    OUObject,
    SessionRecord,
    TrustDirection,
    TrustType,
    UserAccount,
)


class TestUserAccount:
    def test_minimal_user(self):
        user = UserAccount(
            object_id="S-1-5-21-123-456-789-1001",
            distinguished_name="CN=testuser,CN=Users,DC=corp,DC=example,DC=com",
            name="testuser",
            domain="corp.example.com",
            sam_account_name="testuser",
        )
        assert user.object_type == ObjectType.USER
        assert user.enabled is None
        assert user.admin_count is False
        assert user.has_spn is False
        assert user.does_not_require_preauth is False

    def test_kerberoastable_user(self):
        user = UserAccount(
            object_id="S-1-5-21-123-456-789-1002",
            distinguished_name="CN=svc_sql,CN=Users,DC=corp,DC=example,DC=com",
            name="svc_sql",
            domain="corp.example.com",
            sam_account_name="svc_sql",
            enabled=True,
            has_spn=True,
            service_principal_names=["MSSQLSvc/db01.corp.example.com:1433"],
            admin_count=True,
        )
        assert user.has_spn is True
        assert user.admin_count is True

    def test_extra_fields_forbidden(self):
        with pytest.raises(ValidationError):
            UserAccount(
                object_id="S-1-5-21-123",
                distinguished_name="CN=test,DC=corp,DC=com",
                name="test",
                domain="corp.com",
                sam_account_name="test",
                unknown_field="bad",
            )


class TestGroupObject:
    def test_security_group(self):
        group = GroupObject(
            object_id="S-1-5-21-123-456-789-512",
            distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
            name="Domain Admins",
            domain="corp.example.com",
            sam_account_name="Domain Admins",
            scope=GroupScope.GLOBAL,
            is_security=True,
            admin_count=True,
            members=[
                "CN=Administrator,CN=Users,DC=corp,DC=example,DC=com",
            ],
        )
        assert group.object_type == ObjectType.GROUP
        assert len(group.members) == 1


class TestComputerAccount:
    def test_computer_with_delegation(self):
        computer = ComputerAccount(
            object_id="S-1-5-21-123-456-789-2001",
            distinguished_name="CN=WEB01,CN=Computers,DC=corp,DC=example,DC=com",
            name="WEB01",
            domain="corp.example.com",
            sam_account_name="WEB01$",
            dns_hostname="web01.corp.example.com",
            operating_system="Windows Server 2022 Datacenter",
            enabled=True,
            trusted_for_delegation=True,
        )
        assert computer.trusted_for_delegation is True
        assert computer.object_type == ObjectType.COMPUTER


class TestDomainTrust:
    def test_forest_trust(self):
        trust = DomainTrust(
            source_domain="corp.example.com",
            target_domain="partner.example.com",
            direction=TrustDirection.BIDIRECTIONAL,
            trust_type=TrustType.FOREST,
            is_transitive=True,
            sid_filtering_enabled=False,
        )
        assert trust.sid_filtering_enabled is False
        assert trust.trust_type == TrustType.FOREST


class TestCertificateTemplate:
    def test_esc1_template(self):
        tmpl = CertificateTemplate(
            object_id="guid-1234",
            distinguished_name="CN=VulnTemplate,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=com",
            name="VulnTemplate",
            domain="corp.example.com",
            display_name="Vulnerable Template",
            enrollee_supplies_subject=True,
            has_authentication_eku=True,
            requires_manager_approval=False,
            authorized_signatures_required=0,
        )
        assert tmpl.enrollee_supplies_subject is True
        assert tmpl.has_authentication_eku is True


class TestEnumerationResult:
    def test_summary(self):
        result = EnumerationResult(
            domain="corp.example.com",
            users=[
                UserAccount(
                    object_id="S-1-5-21-123-456-789-1001",
                    distinguished_name="CN=test,DC=corp,DC=com",
                    name="test",
                    domain="corp.example.com",
                    sam_account_name="test",
                ),
            ],
            groups=[],
            collection_methods=["Users"],
        )
        summary = result.summary()
        assert summary["users"] == 1
        assert summary["total_objects"] == 1
        assert summary["domain"] == "corp.example.com"

    def test_empty_result(self):
        result = EnumerationResult(domain="test.com")
        assert result.total_objects == 0
