"""Assessment modules that analyze LDAP-enumerated AD objects.

These modules consume an ``EnumerationResult`` and produce
``Finding`` objects with specific, actionable remediation steps —
the gap that BloodHound identifies but doesn't remediate.

Each module maps to a category of risk:
  - Stale / dormant accounts
  - Kerberoasting / AS-REP roasting exposure
  - Unconstrained / constrained delegation abuse
  - Privileged group sprawl
  - ADCS (ESC1–ESC8) misconfiguration
  - Trust configuration weaknesses
  - Password hygiene (never-expires, not-required)
  - Sensitive data in descriptions
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from adsentinel.collectors.enumeration.models import (
    CertificateTemplate,
    ComputerAccount,
    DomainTrust,
    EnumerationResult,
    GroupObject,
    TrustDirection,
    UserAccount,
)
from adsentinel.core.base import AuditModule
from adsentinel.core.models import Finding, Severity, Status


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PRIVILEGED_GROUP_PATTERNS = {
    "domain admins", "enterprise admins", "schema admins",
    "administrators", "account operators", "server operators",
    "backup operators", "print operators", "dnsadmins",
    "group policy creator owners",
}


def _is_privileged_group(name: str) -> bool:
    return name.strip().lower() in _PRIVILEGED_GROUP_PATTERNS


def _days_since(dt: datetime | None) -> int | None:
    if dt is None:
        return None
    delta = datetime.now(UTC) - dt
    return max(0, delta.days)


# ---------------------------------------------------------------------------
# Module: Stale Account Analysis
# ---------------------------------------------------------------------------

class StaleAccountAudit(AuditModule):
    """Identifies dormant, stale, and never-logged-in accounts."""

    module_id = "ADS-ENUM-STALE"
    name = "Stale Account Analysis"
    category = "Account Hygiene"
    description = "Detects stale, dormant, and never-used accounts from enumeration data."

    def __init__(self, *, stale_days: int = 90, dormant_days: int = 180):
        self._stale_days = stale_days
        self._dormant_days = dormant_days

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []
        stale_count = 0
        dormant_count = 0
        never_logged_in = 0

        for user in enum_data.users:
            if not user.enabled:
                continue

            days = _days_since(user.last_logon)

            if days is None and user.logon_count in (None, 0):
                never_logged_in += 1
            elif days is not None and days >= self._dormant_days:
                dormant_count += 1
            elif days is not None and days >= self._stale_days:
                stale_count += 1

        # Collect affected accounts for evidence
        stale_evidence = []
        dormant_evidence = []
        never_evidence = []

        for user in enum_data.users:
            if not user.enabled:
                continue
            days = _days_since(user.last_logon)
            if days is None and user.logon_count in (None, 0):
                never_evidence.append({
                    "account": user.sam_account_name or user.name,
                    "created": str(user.when_created)[:10] if user.when_created else "Unknown",
                    "logon_count": 0,
                })
            elif days is not None and days >= self._dormant_days:
                dormant_evidence.append({
                    "account": user.sam_account_name or user.name,
                    "last_logon": str(user.last_logon)[:10] if user.last_logon else "Never",
                    "days_inactive": days,
                })
            elif days is not None and days >= self._stale_days:
                stale_evidence.append({
                    "account": user.sam_account_name or user.name,
                    "last_logon": str(user.last_logon)[:10] if user.last_logon else "Never",
                    "days_inactive": days,
                })

        stale_count = len(stale_evidence)
        dormant_count = len(dormant_evidence)
        never_logged_in = len(never_evidence)

        if stale_count > 0:
            findings.append(Finding(
                finding_id="ADS-ENUM-STALE-001",
                title="Stale User Accounts Detected",
                category=self.category,
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                description=(
                    f"{stale_count} enabled user accounts have not logged in "
                    f"for over {self._stale_days} days."
                ),
                observed_value=stale_count,
                expected_value=0,
                evidence_details=sorted(stale_evidence, key=lambda x: x["days_inactive"], reverse=True),
                impact=(
                    "Stale accounts increase the attack surface. Compromised "
                    "stale accounts may go undetected for extended periods."
                ),
                remediation=(
                    "1. Export the list of stale accounts and validate with account owners.\n"
                    "2. Disable accounts confirmed as no longer needed.\n"
                    "3. Move disabled accounts to a 'Disabled Users' OU.\n"
                    "4. Implement an automated account lifecycle policy.\n"
                    "PowerShell: Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 "
                    "-UsersOnly | Disable-ADAccount"
                ),
                verification="Re-run enumeration and confirm stale account count is zero.",
            ))

        if dormant_count > 0:
            findings.append(Finding(
                finding_id="ADS-ENUM-STALE-002",
                title="Dormant User Accounts Detected",
                category=self.category,
                severity=Severity.HIGH,
                status=Status.FAIL,
                description=(
                    f"{dormant_count} enabled user accounts have not logged in "
                    f"for over {self._dormant_days} days."
                ),
                observed_value=dormant_count,
                expected_value=0,
                evidence_details=sorted(dormant_evidence, key=lambda x: x["days_inactive"], reverse=True),
                impact=(
                    "Dormant accounts are prime targets for credential stuffing "
                    "and password spraying attacks."
                ),
                remediation=(
                    "1. Immediately disable all dormant accounts.\n"
                    "2. Notify account owners and business unit managers.\n"
                    "3. After 30-day grace period, delete accounts with no business justification.\n"
                    "4. Implement automated dormancy detection.\n"
                    "PowerShell: Search-ADAccount -AccountInactive -TimeSpan 180.00:00:00 "
                    "-UsersOnly | Disable-ADAccount"
                ),
                verification="Re-run enumeration and confirm dormant account count is zero.",
            ))

        if never_logged_in > 0:
            findings.append(Finding(
                finding_id="ADS-ENUM-STALE-003",
                title="Never-Used Accounts Detected",
                category=self.category,
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                description=(
                    f"{never_logged_in} enabled accounts have never been used."
                ),
                observed_value=never_logged_in,
                expected_value=0,
                evidence_details=never_evidence[:50],
                impact="Unused accounts may be orphaned provisioning artifacts.",
                remediation=(
                    "1. Verify provisioning records for each account.\n"
                    "2. Disable accounts with no business owner.\n"
                    "3. Review provisioning workflows for cleanup gaps."
                ),
                verification="Confirm no enabled accounts exist with zero logon history.",
            ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-STALE-001",
                title="Account Staleness Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="No stale or dormant enabled accounts detected.",
                observed_value=0,
                expected_value=0,
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: Kerberos Attack Surface
# ---------------------------------------------------------------------------

class KerberosAttackSurfaceAudit(AuditModule):
    """Detects Kerberoasting and AS-REP roasting exposure."""

    module_id = "ADS-ENUM-KERB"
    name = "Kerberos Attack Surface"
    category = "Kerberos Security"
    description = "Identifies Kerberoastable and AS-REP roastable accounts."

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []

        # Kerberoastable accounts
        kerberoastable = [
            u for u in enum_data.users
            if u.enabled and u.has_spn and not u.is_gmsa
        ]
        priv_kerberoastable = [
            u for u in kerberoastable if u.admin_count
        ]

        if kerberoastable:
            kerb_evidence = [
                {
                    "account": u.sam_account_name or u.name,
                    "spn": ", ".join(u.service_principal_names[:3]) + ("..." if len(u.service_principal_names) > 3 else ""),
                    "privileged": "Yes" if u.admin_count else "No",
                    "pwd_last_set": str(u.password_last_set)[:10] if u.password_last_set else "Unknown",
                }
                for u in kerberoastable
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-KERB-001",
                title="Kerberoastable Accounts Detected",
                category=self.category,
                severity=Severity.HIGH if priv_kerberoastable else Severity.MEDIUM,
                status=Status.FAIL,
                description=(
                    f"{len(kerberoastable)} enabled user accounts have SPNs set "
                    f"(Kerberoastable). {len(priv_kerberoastable)} are privileged."
                ),
                observed_value=len(kerberoastable),
                expected_value=0,
                evidence_details=kerb_evidence,
                impact=(
                    "Attackers can request TGS tickets for these accounts and "
                    "crack them offline. Privileged Kerberoastable accounts "
                    "enable direct domain compromise."
                ),
                remediation=(
                    "1. Migrate SPNs to Group Managed Service Accounts (gMSAs).\n"
                    "2. For accounts that must keep SPNs, set 25+ character passwords.\n"
                    "3. Enable AES-only Kerberos encryption.\n"
                    "4. Remove unnecessary SPNs.\n"
                    "PowerShell: Get-ADUser -Filter {ServicePrincipalName -ne '$null'} "
                    "-Properties ServicePrincipalName | Select Name, ServicePrincipalName"
                ),
                verification="Re-enumerate and confirm SPN-bearing user accounts are zero or gMSA-only.",
            ))

        # AS-REP roastable accounts
        asrep_roastable = [
            u for u in enum_data.users
            if u.enabled and u.does_not_require_preauth
        ]

        if asrep_roastable:
            asrep_evidence = [
                {"account": u.sam_account_name or u.name, "enabled": "Yes" if u.enabled else "No"}
                for u in asrep_roastable
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-KERB-002",
                title="AS-REP Roastable Accounts Detected",
                category=self.category,
                severity=Severity.HIGH,
                status=Status.FAIL,
                description=(
                    f"{len(asrep_roastable)} accounts have Kerberos "
                    f"pre-authentication disabled."
                ),
                observed_value=len(asrep_roastable),
                expected_value=0,
                evidence_details=asrep_evidence,
                impact=(
                    "Attackers can request AS-REP tickets without authentication "
                    "and crack them offline."
                ),
                remediation=(
                    "1. Enable Kerberos pre-authentication on all accounts.\n"
                    "2. Review each account for legitimate need.\n"
                    "PowerShell: Get-ADUser -Filter "
                    "{DoesNotRequirePreAuth -eq $true} | "
                    "Set-ADAccountControl -DoesNotRequirePreAuth $false"
                ),
                verification="Confirm zero accounts have pre-auth disabled.",
            ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-KERB-001",
                title="Kerberos Attack Surface Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="No Kerberoastable or AS-REP roastable accounts detected.",
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: Delegation Abuse
# ---------------------------------------------------------------------------

class DelegationAbuseAudit(AuditModule):
    """Detects unconstrained and constrained delegation misconfigurations."""

    module_id = "ADS-ENUM-DELEG"
    name = "Delegation Configuration"
    category = "Delegation Security"
    description = "Identifies delegation misconfigurations that enable privilege escalation."

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []

        # Unconstrained delegation — computers
        uncon_computers = [
            c for c in enum_data.computers
            if c.enabled and c.trusted_for_delegation
        ]
        # Unconstrained delegation — users
        uncon_users = [
            u for u in enum_data.users
            if u.enabled and u.trusted_for_delegation
        ]

        total_unconstrained = len(uncon_computers) + len(uncon_users)

        if total_unconstrained > 0:
            deleg_evidence = [
                {"object": c.sam_account_name or c.name, "type": "Computer", "os": c.operating_system or "N/A"}
                for c in uncon_computers
            ] + [
                {"object": u.sam_account_name or u.name, "type": "User", "os": "N/A"}
                for u in uncon_users
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-DELEG-001",
                title="Unconstrained Delegation Configured",
                category=self.category,
                severity=Severity.CRITICAL,
                status=Status.FAIL,
                description=(
                    f"{total_unconstrained} objects have unconstrained delegation "
                    f"({len(uncon_computers)} computers, {len(uncon_users)} users). "
                    "Any TGT presented to these hosts is cached and reusable."
                ),
                observed_value=total_unconstrained,
                expected_value=0,
                evidence_details=deleg_evidence,
                impact=(
                    "An attacker who compromises an unconstrained delegation host "
                    "can harvest TGTs from any user who authenticates to it, "
                    "including Domain Admins, enabling full domain compromise."
                ),
                remediation=(
                    "1. Remove unconstrained delegation from all non-DC computers.\n"
                    "2. Replace with constrained delegation or resource-based "
                    "constrained delegation (RBCD).\n"
                    "3. Add sensitive accounts to the 'Protected Users' group.\n"
                    "4. Set 'Account is sensitive and cannot be delegated' on "
                    "privileged accounts.\n"
                    "PowerShell: Get-ADComputer -Filter {TrustedForDelegation -eq $true} | "
                    "Set-ADComputer -TrustedForDelegation $false"
                ),
                verification="Re-enumerate and confirm zero non-DC unconstrained delegation.",
            ))

        # Constrained delegation to privileged services
        constrained_to_ldap = []
        for obj in [*enum_data.computers, *enum_data.users]:
            if not getattr(obj, "enabled", True):
                continue
            for target in obj.allowed_to_delegate_to:
                if target.lower().startswith(("ldap/", "cifs/", "http/")):
                    constrained_to_ldap.append(
                        f"{obj.sam_account_name} -> {target}"
                    )

        if constrained_to_ldap:
            cd_evidence = [
                {"delegation_path": entry}
                for entry in constrained_to_ldap[:30]
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-DELEG-002",
                title="Constrained Delegation to Sensitive Services",
                category=self.category,
                severity=Severity.HIGH,
                status=Status.FAIL,
                description=(
                    f"{len(constrained_to_ldap)} constrained delegation entries "
                    f"target LDAP, CIFS, or HTTP services on domain controllers."
                ),
                observed_value=len(constrained_to_ldap),
                expected_value=0,
                evidence_details=cd_evidence,
                impact=(
                    "Constrained delegation to DC services (LDAP, CIFS) "
                    "can be abused for privilege escalation via S4U2Proxy."
                ),
                remediation=(
                    "1. Remove delegation to DC services where not required.\n"
                    "2. Use RBCD instead of classic constrained delegation.\n"
                    "3. Restrict delegation targets to the minimum required SPNs."
                ),
                verification="Confirm no delegation targets include DC LDAP/CIFS/HTTP SPNs.",
            ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-DELEG-001",
                title="Delegation Configuration Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="No risky delegation configurations detected.",
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: Privileged Group Sprawl
# ---------------------------------------------------------------------------

class PrivilegedGroupAudit(AuditModule):
    """Analyzes privileged group membership for excessive access."""

    module_id = "ADS-ENUM-PRIV"
    name = "Privileged Group Analysis"
    category = "Privileged Access"
    description = "Detects excessive privileged group membership and nested groups."

    def __init__(self, *, max_domain_admins: int = 5):
        self._max_da = max_domain_admins

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []

        # Build group lookup
        group_by_dn = {g.distinguished_name: g for g in enum_data.groups}

        for group in enum_data.groups:
            if not _is_privileged_group(group.name):
                continue

            enabled_members = []
            for member_dn in group.members:
                # Check if it's an enabled user
                for user in enum_data.users:
                    if user.distinguished_name == member_dn and user.enabled:
                        enabled_members.append(user)
                        break

            # Domain Admins specifically
            if group.name.lower() == "domain admins":
                if len(enabled_members) > self._max_da:
                    da_evidence = [
                        {
                            "account": u.sam_account_name or u.name,
                            "admin_count": "Yes" if u.admin_count else "No",
                            "pwd_last_set": str(u.password_last_set)[:10] if u.password_last_set else "Unknown",
                            "last_logon": str(u.last_logon)[:10] if u.last_logon else "Never",
                        }
                        for u in enabled_members
                    ]
                    findings.append(Finding(
                        finding_id="ADS-ENUM-PRIV-001",
                        title="Excessive Domain Admin Membership",
                        category=self.category,
                        severity=Severity.CRITICAL,
                        status=Status.FAIL,
                        description=(
                            f"Domain Admins has {len(enabled_members)} enabled "
                            f"members (threshold: {self._max_da})."
                        ),
                        observed_value=len(enabled_members),
                        expected_value=self._max_da,
                        evidence_details=da_evidence,
                        impact=(
                            "Each Domain Admin account is a Tier-0 asset. "
                            "Excessive membership multiplies the attack surface."
                        ),
                        remediation=(
                            "1. Audit each Domain Admin for business justification.\n"
                            "2. Remove accounts that do not require persistent DA.\n"
                            "3. Implement just-in-time (JIT) privileged access.\n"
                            "4. Use dedicated admin workstations (PAWs).\n"
                            "PowerShell: Get-ADGroupMember 'Domain Admins' | "
                            "Select Name, Enabled"
                        ),
                        verification=(
                            f"Confirm Domain Admins has {self._max_da} or fewer "
                            "enabled members."
                        ),
                    ))

            # Nested groups in privileged groups
            nested_groups = [
                member_dn for member_dn in group.members
                if member_dn in group_by_dn
            ]
            if nested_groups:
                nested_evidence = [
                    {"nested_group": group_by_dn[dn].name if dn in group_by_dn else dn}
                    for dn in nested_groups
                ]
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-PRIV-002-{group.name.replace(' ', '_').upper()[:20]}",
                    title=f"Nested Groups in {group.name}",
                    category=self.category,
                    severity=Severity.HIGH,
                    status=Status.FAIL,
                    description=(
                        f"'{group.name}' contains {len(nested_groups)} nested "
                        f"groups, which obscures effective membership."
                    ),
                    observed_value=len(nested_groups),
                    expected_value=0,
                    evidence_details=nested_evidence,
                    impact=(
                        "Nested group membership hides the true scope of "
                        "privileged access and complicates access reviews."
                    ),
                    remediation=(
                        "1. Flatten privileged group membership to direct users only.\n"
                        "2. Remove nested groups and add required users directly.\n"
                        "3. Document the business justification for each member."
                    ),
                    verification="Confirm privileged groups contain only direct user members.",
                ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-PRIV-001",
                title="Privileged Group Membership Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="Privileged group membership is within acceptable limits.",
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: Password Hygiene
# ---------------------------------------------------------------------------

class PasswordHygieneAudit(AuditModule):
    """Detects accounts with weak password configurations."""

    module_id = "ADS-ENUM-PWD"
    name = "Password Hygiene Analysis"
    category = "Password Security"
    description = "Identifies accounts with password-never-expires, password-not-required, etc."

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []

        never_expires = [
            u for u in enum_data.users
            if u.enabled and u.password_never_expires
        ]
        not_required = [
            u for u in enum_data.users
            if u.enabled and u.password_not_required
        ]

        if never_expires:
            priv = [u for u in never_expires if u.admin_count]
            ne_evidence = [
                {
                    "account": u.sam_account_name or u.name,
                    "privileged": "Yes" if u.admin_count else "No",
                    "pwd_last_set": str(u.password_last_set)[:10] if u.password_last_set else "Unknown",
                }
                for u in never_expires[:50]
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-PWD-001",
                title="Password Never Expires Set on Accounts",
                category=self.category,
                severity=Severity.HIGH if priv else Severity.MEDIUM,
                status=Status.FAIL,
                description=(
                    f"{len(never_expires)} enabled accounts have 'Password Never Expires' "
                    f"set. {len(priv)} are privileged."
                ),
                observed_value=len(never_expires),
                expected_value=0,
                evidence_details=ne_evidence,
                impact=(
                    "Accounts with non-expiring passwords are more vulnerable "
                    "to credential reuse and historical breach exposure."
                ),
                remediation=(
                    "1. Remove the 'Password Never Expires' flag.\n"
                    "2. Set maximum password age per organizational policy.\n"
                    "3. For service accounts, migrate to gMSAs.\n"
                    "PowerShell: Get-ADUser -Filter {PasswordNeverExpires -eq $true "
                    "-and Enabled -eq $true} | Set-ADUser -PasswordNeverExpires $false"
                ),
                verification="Confirm no enabled accounts have PasswordNeverExpires set.",
            ))

        if not_required:
            nr_evidence = [
                {"account": u.sam_account_name or u.name}
                for u in not_required[:50]
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-PWD-002",
                title="Password Not Required Set on Accounts",
                category=self.category,
                severity=Severity.CRITICAL,
                status=Status.FAIL,
                description=(
                    f"{len(not_required)} enabled accounts have "
                    f"'Password Not Required' set."
                ),
                observed_value=len(not_required),
                expected_value=0,
                evidence_details=nr_evidence,
                impact=(
                    "These accounts may have blank passwords, allowing "
                    "unauthenticated access."
                ),
                remediation=(
                    "1. Immediately clear the PASSWD_NOTREQD flag.\n"
                    "2. Force a password reset on all affected accounts.\n"
                    "3. Investigate how the flag was set.\n"
                    "PowerShell: Get-ADUser -Filter {PasswordNotRequired -eq $true} | "
                    "Set-ADUser -PasswordNotRequired $false"
                ),
                verification="Confirm zero accounts have PASSWD_NOTREQD set.",
            ))

        # Sensitive data in descriptions
        sensitive_desc = [
            u for u in enum_data.users
            if u.description and any(
                kw in u.description.lower()
                for kw in ("password", "pwd", "pass:", "cred", "secret")
            )
        ]
        if sensitive_desc:
            sd_evidence = [
                {
                    "account": u.sam_account_name or u.name,
                    "description_preview": (u.description[:60] + "...") if len(u.description or "") > 60 else u.description,
                }
                for u in sensitive_desc[:30]
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-PWD-003",
                title="Potential Credentials in Account Descriptions",
                category=self.category,
                severity=Severity.HIGH,
                status=Status.FAIL,
                description=(
                    f"{len(sensitive_desc)} accounts may have credentials "
                    f"stored in their description field."
                ),
                observed_value=len(sensitive_desc),
                expected_value=0,
                evidence_details=sd_evidence,
                impact=(
                    "Credentials in description fields are readable by all "
                    "authenticated domain users."
                ),
                remediation=(
                    "1. Remove credentials from all description fields.\n"
                    "2. Rotate the exposed passwords immediately.\n"
                    "3. Store credentials in an approved vault.\n"
                    "PowerShell: Get-ADUser -Filter * -Properties Description | "
                    "Where {$_.Description -match 'pass|pwd|cred'}"
                ),
                verification="Confirm no account descriptions contain credential keywords.",
            ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-PWD-001",
                title="Password Hygiene Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="No password hygiene issues detected.",
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: ADCS Misconfiguration (ESC1–ESC4)
# ---------------------------------------------------------------------------

class ADCSMisconfigurationAudit(AuditModule):
    """Comprehensive ADCS security audit: ESC1-ESC8, crypto, validity, audit."""

    module_id = "ADS-ENUM-ADCS"
    name = "ADCS Certificate Services Security"
    category = "Certificate Services"
    description = "Detects exploitable ADCS configurations across ESC1-ESC8 attack paths."

    # All ESC checks with their metadata — used for N/A generation
    _ADCS_CHECKS = [
        ("ADS-ENUM-ADCS-ESC1", "ESC1: Enrollee Supplies Subject", Severity.CRITICAL,
         "Detects templates allowing enrollees to specify arbitrary SANs with authentication EKUs."),
        ("ADS-ENUM-ADCS-ESC2", "ESC2: Any Purpose / No EKU", Severity.CRITICAL,
         "Detects templates with Any Purpose or no EKU, making certificates usable for anything."),
        ("ADS-ENUM-ADCS-ESC3", "ESC3: Enrollment Agent Abuse", Severity.HIGH,
         "Detects enrollment agent templates without manager approval."),
        ("ADS-ENUM-ADCS-ESC4", "ESC4: Template Writable by Low-Priv", Severity.CRITICAL,
         "Detects templates with write permissions granted to non-admin principals."),
        ("ADS-ENUM-ADCS-ESC6", "ESC6: CA SAN Flag Enabled", Severity.CRITICAL,
         "Detects CAs with EDITF_ATTRIBUTESUBJECTALTNAME2 allowing arbitrary SAN in any request."),
        ("ADS-ENUM-ADCS-ESC7", "ESC7: Excessive CA Manager Permissions", Severity.HIGH,
         "Detects non-admin principals with ManageCA or ManageCertificates rights."),
        ("ADS-ENUM-ADCS-ESC8", "ESC8: HTTP Enrollment (NTLM Relay)", Severity.HIGH,
         "Detects HTTP-based enrollment endpoints vulnerable to NTLM relay attacks."),
        ("ADS-ENUM-ADCS-CRYPTO", "Weak Certificate Key Size", Severity.MEDIUM,
         "Detects templates allowing RSA key sizes below 2048 bits."),
        ("ADS-ENUM-ADCS-VALIDITY", "Excessive Certificate Validity", Severity.MEDIUM,
         "Detects templates issuing certificates valid for more than 2 years."),
        ("ADS-ENUM-ADCS-ENROLL", "Broad Enrollment Permissions", Severity.MEDIUM,
         "Detects templates granting enrollment to Authenticated Users or Domain Users."),
        ("ADS-ENUM-ADCS-AUDIT", "CA Audit Logging", Severity.MEDIUM,
         "Detects Enterprise CAs without audit logging enabled."),
    ]

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        # If no ADCS deployed, return all checks as N/A
        if not enum_data.enterprise_cas and not enum_data.certificate_templates:
            return [
                Finding(
                    finding_id=check_id,
                    title=title,
                    category=self.category,
                    severity=sev,
                    status=Status.NOT_APPLICABLE,
                    description="No ADCS Certificate Services detected in this environment.",
                )
                for check_id, title, sev, _ in self._ADCS_CHECKS
            ]

        findings: list[Finding] = []

        # ----- Template-level checks (ESC1-ESC4, crypto, validity) -----
        for tmpl in enum_data.certificate_templates:
            tname = tmpl.name[:30]

            # ESC1: Enrollee supplies subject + auth EKU + no approval
            if (
                tmpl.enrollee_supplies_subject
                and tmpl.has_authentication_eku
                and not tmpl.requires_manager_approval
                and tmpl.authorized_signatures_required == 0
            ):
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC1-{tname}",
                    title=f"ESC1: Enrollee Supplies Subject — {tmpl.display_name}",
                    category=self.category, severity=Severity.CRITICAL, status=Status.FAIL,
                    description=(
                        f"Template '{tmpl.display_name}' allows enrollees to specify "
                        f"an arbitrary SAN with an authentication EKU and no approval."
                    ),
                    observed_value="Enrollee supplies subject + Auth EKU + No approval",
                    expected_value="Manager approval or no enrollee-supplied subject",
                    impact="Any user permitted to enroll can request a certificate as any other user, including Domain Admins.",
                    remediation=(
                        "1. Remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT from the template.\n"
                        "2. Or enable 'CA certificate manager approval'.\n"
                        "3. Restrict enrollment permissions to authorized accounts.\n"
                        "4. Require authorized signatures on the template.\n"
                        "PowerShell: certutil -dsTemplate \"" + tmpl.name + "\" msPKI-Certificate-Name-Flag"
                    ),
                    verification="Re-enumerate and confirm template no longer allows enrollee-supplied SAN.",
                ))

            # ESC2: Any Purpose EKU or No EKU
            if tmpl.has_any_purpose_eku or tmpl.has_no_eku:
                eku_type = "Any Purpose" if tmpl.has_any_purpose_eku else "No EKU (SubCA-like)"
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC2-{tname}",
                    title=f"ESC2: {eku_type} — {tmpl.display_name}",
                    category=self.category, severity=Severity.CRITICAL, status=Status.FAIL,
                    description=f"Template '{tmpl.display_name}' has {eku_type}, making issued certificates usable for any purpose.",
                    observed_value=eku_type, expected_value="Specific, restricted EKUs only",
                    impact="Certificates can be used for client authentication, code signing, or any other purpose.",
                    remediation=(
                        "1. Set specific EKUs on the template (e.g. Client Authentication only).\n"
                        "2. Remove the 'Any Purpose' OID (2.5.29.37.0).\n"
                        "3. Ensure at least one EKU is defined to prevent SubCA-like behavior.\n"
                        "4. Restrict enrollment permissions."
                    ),
                    verification="Confirm template has specific, restricted EKUs.",
                ))

            # ESC3: Enrollment Agent EKU without approval
            if tmpl.has_enrollment_agent_eku and not tmpl.requires_manager_approval:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC3-{tname}",
                    title=f"ESC3: Enrollment Agent — {tmpl.display_name}",
                    category=self.category, severity=Severity.HIGH, status=Status.FAIL,
                    description=(
                        f"Template '{tmpl.display_name}' has the Certificate Request Agent "
                        f"EKU without manager approval, allowing co-signing on behalf of other users."
                    ),
                    observed_value="Enrollment Agent EKU + No manager approval",
                    expected_value="Restricted enrollment agent with approval required",
                    impact="An enrollment agent can request certificates on behalf of any user, enabling impersonation.",
                    remediation=(
                        "1. Enable 'CA certificate manager approval' on the template.\n"
                        "2. Restrict enrollment agent permissions to specific admin accounts.\n"
                        "3. Configure enrollment agent restrictions on the CA:\n"
                        "   certsrv.msc > CA Properties > Enrollment Agents tab\n"
                        "4. Monitor Certificate Request Agent certificate usage."
                    ),
                    verification="Confirm enrollment agent templates require approval and have restricted enrollment.",
                ))

            # ESC4: Low-privileged users can modify the template
            if tmpl.writeable_by_low_priv:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC4-{tname}",
                    title=f"ESC4: Template Writable by Low-Priv — {tmpl.display_name}",
                    category=self.category, severity=Severity.CRITICAL, status=Status.FAIL,
                    description=(
                        f"Template '{tmpl.display_name}' has write permissions granted to "
                        f"low-privileged principals, allowing modification to enable ESC1."
                    ),
                    observed_value="Low-priv users can modify template",
                    expected_value="Only PKI Admins can modify templates",
                    impact="Attacker can reconfigure the template to enable enrollee-supplied SAN and obtain certs as any user.",
                    remediation=(
                        "1. Review template ACL and remove write access for non-admin principals.\n"
                        "2. Grant write permissions only to PKI Admins and Enterprise Admins.\n"
                        "3. Monitor template modifications via audit logs (Event ID 4899)."
                    ),
                    verification="Confirm only authorized PKI administrators have write access to the template.",
                ))

            # Auth template without approval (general — skip if ESC1 already flagged)
            if (
                tmpl.has_authentication_eku
                and not tmpl.requires_manager_approval
                and not tmpl.enrollee_supplies_subject
            ):
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-AUTH-{tname}",
                    title=f"Auth Template Without Approval — {tmpl.display_name}",
                    category=self.category, severity=Severity.MEDIUM, status=Status.FAIL,
                    description=f"Template '{tmpl.display_name}' issues authentication certificates without manager approval.",
                    observed_value="No manager approval required",
                    expected_value="Manager approval or restricted enrollment",
                    impact="Unauthorized certificate issuance may enable impersonation.",
                    remediation=(
                        "1. Enable CA certificate manager approval on the template.\n"
                        "2. Restrict enrollment permissions to authorized accounts only.\n"
                        "3. Audit issued certificates for anomalies."
                    ),
                    verification="Confirm approval is required or enrollment is restricted.",
                ))

            # Weak crypto: key size < 2048 bits
            if tmpl.minimum_key_size is not None and tmpl.minimum_key_size < 2048:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-CRYPTO-{tname}",
                    title=f"Weak Key Size — {tmpl.display_name}",
                    category=self.category, severity=Severity.MEDIUM, status=Status.FAIL,
                    description=f"Template '{tmpl.display_name}' allows minimum key size of {tmpl.minimum_key_size} bits.",
                    observed_value=f"{tmpl.minimum_key_size} bits",
                    expected_value="2048 bits minimum",
                    impact="Certificates with short keys are vulnerable to factoring attacks.",
                    remediation=(
                        "1. Set minimum key size to 2048 bits or higher:\n"
                        "   certutil -dsTemplate \"" + tmpl.name + "\" msPKI-Minimal-Key-Size 2048\n"
                        "2. Consider 4096-bit RSA or ECDSA P-256 for new templates.\n"
                        "3. Revoke and re-issue any certificates with weak keys."
                    ),
                    verification="Confirm minimum key size is 2048 bits or higher.",
                ))

            # Overly long validity (> 730 days)
            if tmpl.validity_days is not None and tmpl.validity_days > 730:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-VALIDITY-{tname}",
                    title=f"Excessive Certificate Validity — {tmpl.display_name}",
                    category=self.category, severity=Severity.MEDIUM, status=Status.FAIL,
                    description=(
                        f"Template '{tmpl.display_name}' issues certificates valid for "
                        f"{tmpl.validity_days} days ({tmpl.validity_days // 365} years)."
                    ),
                    observed_value=f"{tmpl.validity_days} days",
                    expected_value="730 days (2 years) maximum",
                    impact="Long-lived certificates extend the window of compromise if a private key is stolen.",
                    remediation=(
                        "1. Reduce certificate validity to 1-2 years maximum.\n"
                        "2. For machine certificates, consider 1-year validity with auto-renewal.\n"
                        "3. Update the template validity period in Certificate Templates MMC."
                    ),
                    verification="Confirm certificate validity does not exceed 2 years.",
                ))

            # Broad enrollment: Authenticated Users or Domain Users
            broad_sids = {"S-1-5-11", "S-1-5-513"}
            broad_names = {"authenticated users", "domain users", "everyone"}
            broad_enrollees = [
                p for p in tmpl.enrollment_permissions
                if p in broad_sids or p.lower() in broad_names
            ]
            if broad_enrollees and tmpl.has_authentication_eku:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ENROLL-{tname}",
                    title=f"Broad Enrollment Permissions — {tmpl.display_name}",
                    category=self.category, severity=Severity.MEDIUM, status=Status.FAIL,
                    description=f"Template '{tmpl.display_name}' grants enrollment to broad groups ({', '.join(broad_enrollees)}).",
                    observed_value=f"Enrollment open to: {', '.join(broad_enrollees)}",
                    expected_value="Enrollment restricted to specific security groups",
                    impact="Any domain user can request authentication certificates, expanding the attack surface.",
                    remediation=(
                        "1. Remove 'Authenticated Users' and 'Domain Users' from enrollment ACL.\n"
                        "2. Grant enrollment only to specific security groups that need certificates.\n"
                        "3. Review and document enrollment requirements per template."
                    ),
                    verification="Confirm enrollment is restricted to authorized groups only.",
                ))

        # ----- CA-level checks (ESC6, ESC7, ESC8, audit) -----
        for ca in enum_data.enterprise_cas:
            cname = ca.name[:30]

            # ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 flag
            if ca.san_flag_enabled:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC6-{cname}",
                    title=f"ESC6: SAN Flag Enabled — {ca.display_name}",
                    category=self.category, severity=Severity.CRITICAL, status=Status.FAIL,
                    description=f"CA '{ca.display_name}' has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled.",
                    observed_value="EDITF_ATTRIBUTESUBJECTALTNAME2 = Enabled",
                    expected_value="EDITF_ATTRIBUTESUBJECTALTNAME2 = Disabled",
                    impact="Overrides template SAN settings — any user can request a cert as any other user on any template.",
                    remediation=(
                        "1. Disable the SAN flag on the CA:\n"
                        "   certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2\n"
                        "2. Restart the CA service: net stop certsvc && net start certsvc\n"
                        "3. Audit all certificates issued while the flag was enabled.\n"
                        "4. Consider revoking suspicious certificates."
                    ),
                    verification="Run 'certutil -getreg policy\\EditFlags' and confirm SAN flag is cleared.",
                ))

            # ESC7: ManageCA held by non-admins
            safe_principals = {"enterprise admins", "domain admins", "administrators", "cert publishers"}
            risky_managers = [p for p in ca.manage_ca_principals if p.lower() not in safe_principals]
            if risky_managers:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC7-{cname}",
                    title=f"ESC7: Excessive CA Permissions — {ca.display_name}",
                    category=self.category, severity=Severity.HIGH, status=Status.FAIL,
                    description=f"CA '{ca.display_name}' grants ManageCA to non-admin principals: {', '.join(risky_managers[:5])}.",
                    observed_value=f"ManageCA held by: {', '.join(risky_managers[:5])}",
                    expected_value="Only Enterprise Admins and PKI Admins",
                    impact="ManageCA holders can enable ESC6, approve pending requests, and issue arbitrary certificates.",
                    remediation=(
                        "1. Review CA security: certsrv.msc > CA Properties > Security tab\n"
                        "2. Remove ManageCA and ManageCertificates from non-admin accounts.\n"
                        "3. Grant CA management only to dedicated PKI admin group.\n"
                        "4. Enable CA audit logging to track management actions."
                    ),
                    verification="Confirm only authorized PKI administrators have ManageCA/ManageCertificates.",
                ))

            # ESC8: HTTP enrollment endpoint
            if ca.has_http_enrollment:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-ESC8-{cname}",
                    title=f"ESC8: HTTP Enrollment — {ca.display_name}",
                    category=self.category, severity=Severity.HIGH, status=Status.FAIL,
                    description=f"CA '{ca.display_name}' has HTTP enrollment endpoints vulnerable to NTLM relay.",
                    observed_value=f"HTTP endpoints: {', '.join(ca.enrollment_endpoints[:3])}",
                    expected_value="No HTTP enrollment or EPA enforced",
                    impact="Attackers can relay NTLM authentication to the CA HTTP endpoint to obtain certificates.",
                    remediation=(
                        "1. Disable HTTP enrollment if not required.\n"
                        "2. If needed, enforce EPA (Extended Protection for Authentication) in IIS.\n"
                        "3. Require HTTPS-only for enrollment endpoints.\n"
                        "4. Enable NTLM relay protections (channel binding)."
                    ),
                    verification="Confirm HTTP enrollment is disabled or EPA is enforced.",
                ))

            # CA audit logging disabled
            if not ca.audit_filter_enabled:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-ADCS-AUDIT-{cname}",
                    title=f"CA Audit Logging Disabled — {ca.display_name}",
                    category=self.category, severity=Severity.MEDIUM, status=Status.FAIL,
                    description=f"CA '{ca.display_name}' does not have audit logging enabled.",
                    observed_value="Audit filter not enabled",
                    expected_value="CA audit logging enabled for all events",
                    impact="No visibility into certificate issuance, revocation, or CA management changes.",
                    remediation=(
                        "1. Enable CA audit logging: certutil -setreg CA\\AuditFilter 127\n"
                        "2. Restart the CA service.\n"
                        "3. Configure Windows audit policy for 'Audit Certification Services'.\n"
                        "4. Forward CA audit events to SIEM for monitoring."
                    ),
                    verification="Run 'certutil -getreg CA\\AuditFilter' and confirm value is 127.",
                ))

        # Summary if no issues detected
        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-ADCS-001",
                title="ADCS Certificate Services Security",
                category=self.category, severity=Severity.INFORMATIONAL, status=Status.PASS,
                description="No exploitable ADCS configurations detected.",
            ))

        return findings


# ---------------------------------------------------------------------------
# Module: Trust Security
# ---------------------------------------------------------------------------

class TrustSecurityAudit(AuditModule):
    """Analyzes each domain trust for security weaknesses."""

    module_id = "ADS-ENUM-TRUST"
    name = "Trust Configuration Security"
    category = "Trust Security"
    description = "Detects risky trust configurations per trust relationship."

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        if not enum_data.trusts:
            return [Finding(
                finding_id="ADS-ENUM-TRUST-001",
                title="Trust Configuration Review",
                category=self.category, severity=Severity.INFORMATIONAL,
                status=Status.NOT_APPLICABLE,
                description="No domain or forest trusts detected.",
            )]

        findings: list[Finding] = []

        for trust in enum_data.trusts:
            td = trust.target_domain[:30]
            tgt = trust.target_domain
            src = trust.source_domain
            direction = trust.direction.value
            ttype = trust.trust_type.value

            # --- SID Filtering ---
            if trust.sid_filtering_enabled:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-TRUST-001-{td}",
                    title=f"SID Filtering — {tgt}",
                    category=self.category, severity=Severity.CRITICAL,
                    status=Status.PASS,
                    description=f"SID filtering is enabled on the {direction} {ttype} trust to '{tgt}'.",
                    observed_value="Enabled",
                    expected_value="Enabled",
                    verification="SID filtering (quarantine) is active.",
                ))
            else:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-TRUST-001-{td}",
                    title=f"SID Filtering Disabled — {tgt}",
                    category=self.category, severity=Severity.CRITICAL,
                    status=Status.FAIL,
                    description=(
                        f"SID filtering is disabled on the {direction} {ttype} trust to '{tgt}'. "
                        f"SID history from that domain is accepted without filtering."
                    ),
                    observed_value="Disabled",
                    expected_value="Enabled",
                    impact=(
                        "An attacker who compromises the trusted domain can inject arbitrary "
                        "SIDs (e.g. Enterprise Admins) into tokens, gaining full access to this domain."
                    ),
                    remediation=(
                        f"1. Enable SID filtering on the trust:\n"
                        f"   netdom trust {src} /domain:{tgt} /quarantine:yes\n"
                        f"2. Test application compatibility — some legacy apps use SID history.\n"
                        f"3. For forest trusts, also enable selective authentication:\n"
                        f"   netdom trust {src} /domain:{tgt} /SelectiveAuth:yes"
                    ),
                    verification="Run 'netdom trust /verify' and confirm SID filtering is enabled.",
                ))

            # --- TGT Delegation ---
            if not trust.tgt_delegation_enabled:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-TRUST-002-{td}",
                    title=f"TGT Delegation — {tgt}",
                    category=self.category, severity=Severity.HIGH,
                    status=Status.PASS,
                    description=f"TGT delegation is disabled on the trust to '{tgt}'.",
                    observed_value="Disabled",
                    expected_value="Disabled",
                    verification="TGT delegation is properly restricted.",
                ))
            else:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-TRUST-002-{td}",
                    title=f"TGT Delegation Enabled — {tgt}",
                    category=self.category, severity=Severity.HIGH,
                    status=Status.FAIL,
                    description=f"TGT delegation is enabled on the {direction} trust to '{tgt}'.",
                    observed_value="Enabled",
                    expected_value="Disabled",
                    impact="Unconstrained delegation across the trust boundary enables cross-domain TGT harvesting.",
                    remediation=(
                        f"1. Disable TGT delegation on the trust:\n"
                        f"   netdom trust {src} /domain:{tgt} /EnableTGTDelegation:no\n"
                        f"2. Use constrained delegation or RBCD for cross-domain scenarios."
                    ),
                    verification="Confirm TGT delegation is disabled.",
                ))

            # --- Selective Authentication ---
            if trust.trust_type.value in ("Forest", "External"):
                if trust.selective_authentication:
                    findings.append(Finding(
                        finding_id=f"ADS-ENUM-TRUST-003-{td}",
                        title=f"Selective Authentication — {tgt}",
                        category=self.category, severity=Severity.MEDIUM,
                        status=Status.PASS,
                        description=f"Selective authentication is enabled on the {ttype} trust to '{tgt}'.",
                        observed_value="Enabled",
                        expected_value="Enabled for Forest/External trusts",
                        verification="Selective authentication restricts access to explicitly permitted resources.",
                    ))
                else:
                    findings.append(Finding(
                        finding_id=f"ADS-ENUM-TRUST-003-{td}",
                        title=f"Selective Auth Disabled — {tgt}",
                        category=self.category, severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        description=(
                            f"Selective authentication is disabled on the {ttype} trust to '{tgt}'. "
                            f"All users from '{tgt}' can authenticate to any resource in this domain."
                        ),
                        observed_value="Disabled (domain-wide authentication)",
                        expected_value="Enabled (selective authentication)",
                        impact=(
                            "Any user from the trusted domain/forest can authenticate to any resource. "
                            "Selective authentication restricts this to explicitly permitted objects only."
                        ),
                        remediation=(
                            f"1. Enable selective authentication on the trust:\n"
                            f"   netdom trust {src} /domain:{tgt} /SelectiveAuth:yes\n"
                            f"2. Grant 'Allowed to Authenticate' permission on target servers:\n"
                            f"   dsacls \"CN=<Server>,OU=...\" /G \"{tgt}\\<Group>:CA;Allowed to Authenticate\"\n"
                            f"3. Test application access before broad rollout."
                        ),
                        verification="Confirm selective authentication is enabled on all Forest/External trusts.",
                    ))

            # --- RC4-only Encryption ---
            if trust.rc4_encryption_only:
                findings.append(Finding(
                    finding_id=f"ADS-ENUM-TRUST-004-{td}",
                    title=f"RC4-Only Trust Encryption — {tgt}",
                    category=self.category, severity=Severity.MEDIUM,
                    status=Status.FAIL,
                    description=f"The trust to '{tgt}' uses RC4 encryption only — AES is not enabled.",
                    observed_value="RC4 only",
                    expected_value="AES-256 supported",
                    impact="RC4 is cryptographically weak and vulnerable to offline cracking. Trust tickets can be forged more easily.",
                    remediation=(
                        f"1. Enable AES encryption on the trust:\n"
                        f"   ksetup /SetEncTypeAttr {tgt} AES256-CTS-HMAC-SHA1-96\n"
                        f"2. Ensure both sides support AES (requires Server 2008+ domain functional level).\n"
                        f"3. After enabling, reset the trust password:\n"
                        f"   netdom trust {src} /domain:{tgt} /reset"
                    ),
                    verification="Confirm trust supports AES encryption.",
                ))

        return findings


# ---------------------------------------------------------------------------
# Module: Computer Hygiene
# ---------------------------------------------------------------------------

class ComputerHygieneAudit(AuditModule):
    """Analyzes computer account hygiene and OS currency."""

    module_id = "ADS-ENUM-COMP"
    name = "Computer Account Hygiene"
    category = "Computer Security"
    description = "Detects stale computers, unsupported OS, and missing LAPS."

    def __init__(self, *, stale_days: int = 90):
        self._stale_days = stale_days

    def assess(self, configuration: dict[str, Any]) -> list[Finding]:
        enum_data: EnumerationResult | None = configuration.get("enumeration_result")
        if enum_data is None:
            return []

        findings: list[Finding] = []
        enabled_computers = [c for c in enum_data.computers if c.enabled]

        # Stale computers
        stale = [
            c for c in enabled_computers
            if c.last_logon and _days_since(c.last_logon)
            and _days_since(c.last_logon) >= self._stale_days  # type: ignore[operator]
        ]
        if stale:
            stale_comp_evidence = [
                {
                    "computer": c.sam_account_name or c.name,
                    "os": c.operating_system or "Unknown",
                    "last_logon": str(c.last_logon)[:10] if c.last_logon else "Never",
                    "days_inactive": _days_since(c.last_logon) or 0,
                }
                for c in stale[:30]
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-COMP-001",
                title="Stale Computer Accounts Detected",
                category=self.category,
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                description=(
                    f"{len(stale)} enabled computer accounts have not "
                    f"logged in for over {self._stale_days} days."
                ),
                observed_value=len(stale),
                expected_value=0,
                evidence_details=sorted(stale_comp_evidence, key=lambda x: x["days_inactive"], reverse=True),
                impact="Stale computer accounts can be repurposed by attackers.",
                remediation=(
                    "1. Disable stale computer accounts.\n"
                    "2. Move to 'Disabled Computers' OU.\n"
                    "3. Delete after validation period.\n"
                    "PowerShell: Search-ADAccount -AccountInactive "
                    f"-TimeSpan {self._stale_days}.00:00:00 -ComputersOnly | "
                    "Disable-ADAccount"
                ),
                verification="Re-enumerate and confirm zero stale enabled computers.",
            ))

        # Missing LAPS
        no_laps = [c for c in enabled_computers if not c.has_laps]
        if no_laps and enabled_computers:
            pct = round(len(no_laps) / len(enabled_computers) * 100, 1)
            # Show top 20 for LAPS since the list can be huge
            laps_evidence = [
                {"computer": c.sam_account_name or c.name, "os": c.operating_system or "Unknown"}
                for c in no_laps[:20]
            ]
            if len(no_laps) > 20:
                laps_evidence.append({"computer": f"... and {len(no_laps) - 20} more", "os": ""})
            findings.append(Finding(
                finding_id="ADS-ENUM-COMP-002",
                title="LAPS Not Deployed",
                category=self.category,
                severity=Severity.HIGH,
                status=Status.FAIL,
                description=(
                    f"{len(no_laps)} of {len(enabled_computers)} enabled "
                    f"computers ({pct}%) do not have LAPS deployed."
                ),
                observed_value=len(no_laps),
                expected_value=0,
                evidence_details=laps_evidence,
                impact=(
                    "Without LAPS, local administrator passwords may be "
                    "shared across computers, enabling lateral movement."
                ),
                remediation=(
                    "1. Deploy Windows LAPS (or legacy LAPS) via Group Policy.\n"
                    "2. Configure LAPS password policy (complexity, age).\n"
                    "3. Verify LAPS attribute is populated after deployment.\n"
                    "4. Restrict LAPS password read access to authorized admins."
                ),
                verification="Confirm all enabled computers have LAPS attributes populated.",
            ))

        # Unsupported OS detection
        unsupported_patterns = [
            "windows server 2003", "windows server 2008",
            "windows xp", "windows vista", "windows 7",
            "windows server 2012",
        ]
        unsupported = [
            c for c in enabled_computers
            if c.operating_system and any(
                pat in c.operating_system.lower()
                for pat in unsupported_patterns
            )
        ]
        if unsupported:
            os_evidence = [
                {
                    "computer": c.sam_account_name or c.name,
                    "operating_system": c.operating_system or "Unknown",
                    "last_logon": str(c.last_logon)[:10] if c.last_logon else "Never",
                }
                for c in unsupported
            ]
            findings.append(Finding(
                finding_id="ADS-ENUM-COMP-003",
                title="Unsupported Operating Systems Detected",
                category=self.category,
                severity=Severity.CRITICAL,
                status=Status.FAIL,
                description=(
                    f"{len(unsupported)} computers run unsupported operating systems."
                ),
                observed_value=len(unsupported),
                expected_value=0,
                evidence_details=os_evidence,
                impact=(
                    "Unsupported OS receives no security patches, "
                    "leaving known vulnerabilities exploitable."
                ),
                remediation=(
                    "1. Upgrade or decommission unsupported systems.\n"
                    "2. If migration is not immediate, isolate in a restricted VLAN.\n"
                    "3. Document risk acceptance for any exceptions."
                ),
                verification="Confirm no enabled computers run unsupported OS versions.",
            ))

        if not findings:
            findings.append(Finding(
                finding_id="ADS-ENUM-COMP-001",
                title="Computer Hygiene Review",
                category=self.category,
                severity=Severity.INFORMATIONAL,
                status=Status.PASS,
                description="Computer account hygiene is within acceptable parameters.",
            ))

        return findings
