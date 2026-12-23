"""Tests for enumeration-based security assessment modules."""

from datetime import UTC, datetime, timedelta

import pytest

from adsentinel.collectors.enumeration.models import (
    CertificateTemplate,
    ComputerAccount,
    DomainTrust,
    EnumerationResult,
    GroupObject,
    GroupScope,
    ObjectType,
    TrustDirection,
    TrustType,
    UserAccount,
)
from adsentinel.core.models import Status
from adsentinel.modules.enumeration_assessment import (
    ADCSMisconfigurationAudit,
    ComputerHygieneAudit,
    DelegationAbuseAudit,
    KerberosAttackSurfaceAudit,
    PasswordHygieneAudit,
    PrivilegedGroupAudit,
    StaleAccountAudit,
    TrustSecurityAudit,
)


def _make_user(
    name: str,
    *,
    enabled: bool = True,
    last_logon: datetime | None = None,
    has_spn: bool = False,
    admin_count: bool = False,
    does_not_require_preauth: bool = False,
    password_never_expires: bool = False,
    password_not_required: bool = False,
    trusted_for_delegation: bool = False,
    description: str | None = None,
    member_of: list[str] | None = None,
    logon_count: int | None = 1,
) -> UserAccount:
    return UserAccount(
        object_id=f"S-1-5-21-111-222-333-{hash(name) % 10000}",
        distinguished_name=f"CN={name},CN=Users,DC=corp,DC=com",
        name=name,
        domain="corp.example.com",
        sam_account_name=name,
        enabled=enabled,
        last_logon=last_logon,
        has_spn=has_spn,
        admin_count=admin_count,
        does_not_require_preauth=does_not_require_preauth,
        password_never_expires=password_never_expires,
        password_not_required=password_not_required,
        trusted_for_delegation=trusted_for_delegation,
        description=description,
        member_of=member_of or [],
        logon_count=logon_count,
    )


def _make_computer(
    name: str,
    *,
    enabled: bool = True,
    last_logon: datetime | None = None,
    trusted_for_delegation: bool = False,
    has_laps: bool = True,
    operating_system: str | None = "Windows Server 2022",
) -> ComputerAccount:
    return ComputerAccount(
        object_id=f"S-1-5-21-111-222-333-{hash(name) % 10000}",
        distinguished_name=f"CN={name},CN=Computers,DC=corp,DC=com",
        name=name,
        domain="corp.example.com",
        sam_account_name=f"{name}$",
        enabled=enabled,
        last_logon=last_logon,
        trusted_for_delegation=trusted_for_delegation,
        has_laps=has_laps,
        operating_system=operating_system,
    )


def _enum_result(**kwargs) -> EnumerationResult:
    defaults = {"domain": "corp.example.com"}
    defaults.update(kwargs)
    return EnumerationResult(**defaults)


# ---------------------------------------------------------------------------
# StaleAccountAudit
# ---------------------------------------------------------------------------

class TestStaleAccountAudit:
    def test_detects_stale_accounts(self):
        stale_date = datetime.now(UTC) - timedelta(days=100)
        result = _enum_result(users=[
            _make_user("active", last_logon=datetime.now(UTC)),
            _make_user("stale", last_logon=stale_date),
        ])
        findings = StaleAccountAudit().assess({"enumeration_result": result})
        failed = [f for f in findings if f.status == Status.FAIL]
        assert len(failed) >= 1
        assert any("stale" in f.title.lower() for f in failed)

    def test_detects_dormant_accounts(self):
        dormant_date = datetime.now(UTC) - timedelta(days=200)
        result = _enum_result(users=[
            _make_user("dormant", last_logon=dormant_date),
        ])
        findings = StaleAccountAudit().assess({"enumeration_result": result})
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("dormant" in f.title.lower() for f in failed)

    def test_detects_never_logged_in(self):
        result = _enum_result(users=[
            _make_user("orphan", last_logon=None, logon_count=0),
        ])
        findings = StaleAccountAudit().assess({"enumeration_result": result})
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("never" in f.title.lower() for f in failed)

    def test_clean_environment_passes(self):
        result = _enum_result(users=[
            _make_user("active", last_logon=datetime.now(UTC)),
        ])
        findings = StaleAccountAudit().assess({"enumeration_result": result})
        assert all(f.status == Status.PASS for f in findings)

    def test_no_enum_data_returns_empty(self):
        findings = StaleAccountAudit().assess({})
        assert findings == []


# ---------------------------------------------------------------------------
# KerberosAttackSurfaceAudit
# ---------------------------------------------------------------------------

class TestKerberosAttackSurface:
    def test_detects_kerberoastable(self):
        result = _enum_result(users=[
            _make_user("svc_sql", has_spn=True),
        ])
        findings = KerberosAttackSurfaceAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("kerberoast" in f.title.lower() for f in failed)

    def test_detects_asrep_roastable(self):
        result = _enum_result(users=[
            _make_user("legacy", does_not_require_preauth=True),
        ])
        findings = KerberosAttackSurfaceAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("as-rep" in f.title.lower() for f in failed)

    def test_no_exposure_passes(self):
        result = _enum_result(users=[
            _make_user("normal"),
        ])
        findings = KerberosAttackSurfaceAudit().assess(
            {"enumeration_result": result}
        )
        assert all(f.status == Status.PASS for f in findings)


# ---------------------------------------------------------------------------
# DelegationAbuseAudit
# ---------------------------------------------------------------------------

class TestDelegationAbuse:
    def test_detects_unconstrained_delegation(self):
        result = _enum_result(computers=[
            _make_computer("WEB01", trusted_for_delegation=True),
        ])
        findings = DelegationAbuseAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("unconstrained" in f.title.lower() for f in failed)

    def test_no_delegation_passes(self):
        result = _enum_result(computers=[
            _make_computer("SRV01"),
        ])
        findings = DelegationAbuseAudit().assess(
            {"enumeration_result": result}
        )
        assert all(f.status == Status.PASS for f in findings)


# ---------------------------------------------------------------------------
# PrivilegedGroupAudit
# ---------------------------------------------------------------------------

class TestPrivilegedGroupAudit:
    def test_detects_excessive_domain_admins(self):
        members = [
            _make_user(f"admin{i}") for i in range(10)
        ]
        da_group = GroupObject(
            object_id="S-1-5-21-111-222-333-512",
            distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=com",
            name="Domain Admins",
            domain="corp.example.com",
            sam_account_name="Domain Admins",
            members=[u.distinguished_name for u in members],
        )
        result = _enum_result(users=members, groups=[da_group])
        findings = PrivilegedGroupAudit(max_domain_admins=5).assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("excessive" in f.title.lower() for f in failed)


# ---------------------------------------------------------------------------
# PasswordHygieneAudit
# ---------------------------------------------------------------------------

class TestPasswordHygiene:
    def test_detects_password_never_expires(self):
        result = _enum_result(users=[
            _make_user("svc", password_never_expires=True),
        ])
        findings = PasswordHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("never expires" in f.title.lower() for f in failed)

    def test_detects_password_not_required(self):
        result = _enum_result(users=[
            _make_user("legacy", password_not_required=True),
        ])
        findings = PasswordHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("not required" in f.title.lower() for f in failed)

    def test_detects_credentials_in_description(self):
        result = _enum_result(users=[
            _make_user("admin", description="password is Summer2024!"),
        ])
        findings = PasswordHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("credential" in f.title.lower() for f in failed)


# ---------------------------------------------------------------------------
# ADCSMisconfigurationAudit
# ---------------------------------------------------------------------------

class TestADCSMisconfiguration:
    def test_detects_esc1(self):
        tmpl = CertificateTemplate(
            object_id="guid-esc1",
            distinguished_name="CN=VulnTmpl,CN=CertTemplates,DC=corp,DC=com",
            name="VulnTmpl",
            domain="corp.example.com",
            display_name="Vulnerable Template",
            enrollee_supplies_subject=True,
            has_authentication_eku=True,
            requires_manager_approval=False,
            authorized_signatures_required=0,
        )
        result = _enum_result(certificate_templates=[tmpl])
        findings = ADCSMisconfigurationAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("esc1" in f.finding_id.lower() for f in failed)


# ---------------------------------------------------------------------------
# TrustSecurityAudit
# ---------------------------------------------------------------------------

class TestTrustSecurity:
    def test_detects_sid_filtering_disabled(self):
        trust = DomainTrust(
            source_domain="corp.example.com",
            target_domain="partner.com",
            direction=TrustDirection.BIDIRECTIONAL,
            trust_type=TrustType.FOREST,
            sid_filtering_enabled=False,
        )
        result = _enum_result(trusts=[trust])
        findings = TrustSecurityAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("sid filtering" in f.title.lower() for f in failed)


# ---------------------------------------------------------------------------
# ComputerHygieneAudit
# ---------------------------------------------------------------------------

class TestComputerHygiene:
    def test_detects_missing_laps(self):
        result = _enum_result(computers=[
            _make_computer("SRV01", has_laps=False),
        ])
        findings = ComputerHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("laps" in f.title.lower() for f in failed)

    def test_detects_unsupported_os(self):
        result = _enum_result(computers=[
            _make_computer("OLD01", operating_system="Windows Server 2008 R2"),
        ])
        findings = ComputerHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("unsupported" in f.title.lower() for f in failed)

    def test_detects_stale_computers(self):
        stale_date = datetime.now(UTC) - timedelta(days=100)
        result = _enum_result(computers=[
            _make_computer("GHOST01", last_logon=stale_date),
        ])
        findings = ComputerHygieneAudit().assess(
            {"enumeration_result": result}
        )
        failed = [f for f in findings if f.status == Status.FAIL]
        assert any("stale" in f.title.lower() for f in failed)
