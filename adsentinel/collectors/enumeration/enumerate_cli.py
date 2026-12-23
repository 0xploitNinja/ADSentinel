"""CLI command for LDAP-based AD enumeration and full security assessment.

Collects live AD data via LDAP, runs 64 technical security controls
(34 policy + 30 enumeration), maps to compliance frameworks
(PCI DSS, NIST, ISO, CIS, SOC 2), and generates an interactive HTML report.

Usage:
    adsentinel enumerate \\
        --server dc01.corp.example.com \\
        --domain corp.example.com \\
        --username "corp.example.com\\\\admin.user" \\
        --port 389 --no-ssl \\
        --output results/enumeration.json \\
        --report results/assessment.html

The password is read from the ADSENTINEL_LDAP_PASSWORD environment
variable or prompted interactively. It is never logged or stored.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from adsentinel.collectors.base import CollectionError

console = Console()


def _enrich_remediation(findings: list, enum_result: object) -> None:
    """Add detailed 'Why Failed → What Should Be → How to Fix' to each finding."""
    from adsentinel.core.models import Status

    # Detailed remediation map: finding_id -> (reason, baseline, remediation)
    detailed = {
        "ADS-PWD-001": {
            "reason": "The domain minimum password length is set to {observed}, which is below the recommended baseline.",
            "baseline": "Minimum password length should be at least 14 characters (NIST SP 800-63B recommends 8+, CIS recommends 14+).",
            "fix": (
                "1. Open Group Policy Management Console (GPMC).\n"
                "2. Edit the Default Domain Policy.\n"
                "3. Navigate to: Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Password Policy.\n"
                "4. Set 'Minimum password length' to 14 or higher.\n"
                "5. Run 'gpupdate /force' on the domain controller.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -MinPasswordLength 14"
            ),
        },
        "ADS-PWD-002": {
            "reason": "Password history is set to {observed}, allowing users to reuse previous passwords immediately.",
            "baseline": "Password history should enforce at least 24 remembered passwords to prevent reuse.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Password Policy.\n"
                "3. Set 'Enforce password history' to 24 passwords remembered.\n"
                "4. Run 'gpupdate /force'.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -PasswordHistoryCount 24"
            ),
        },
        "ADS-PWD-003": {
            "reason": "Password complexity requirement is not enforced ({observed}).",
            "baseline": "Password complexity should be enabled, requiring uppercase, lowercase, digits, and special characters.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Password Policy.\n"
                "3. Set 'Password must meet complexity requirements' to Enabled.\n"
                "4. Run 'gpupdate /force'.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -ComplexityEnabled $true"
            ),
        },
        "ADS-PWD-004": {
            "reason": "Reversible encryption is enabled ({observed}), storing passwords in a recoverable format.",
            "baseline": "Reversible encryption must be disabled — it is equivalent to storing plaintext passwords.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Password Policy.\n"
                "3. Set 'Store passwords using reversible encryption' to Disabled.\n"
                "4. Force password reset on all affected accounts.\n"
                "5. Run 'gpupdate /force'."
            ),
        },
        "ADS-LCK-001": {
            "reason": "Account lockout threshold is set to {observed}.",
            "baseline": "Account lockout threshold should be between 3-5 attempts to prevent brute-force attacks while avoiding excessive lockouts.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Account Lockout Policy.\n"
                "3. Set 'Account lockout threshold' to 5 invalid logon attempts.\n"
                "4. Set 'Account lockout duration' to 30 minutes.\n"
                "5. Set 'Reset account lockout counter after' to 30 minutes.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -LockoutThreshold 5 -LockoutDuration 00:30:00 -LockoutObservationWindow 00:30:00"
            ),
        },
        "ADS-LCK-002": {
            "reason": "Account lockout duration is {observed} minutes.",
            "baseline": "Lockout duration should be at least 30 minutes to slow brute-force attacks.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Account Lockout Policy.\n"
                "3. Set 'Account lockout duration' to 30 minutes or higher.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -LockoutDuration 00:30:00"
            ),
        },
        "ADS-LCK-003": {
            "reason": "Lockout counter reset window is {observed} minutes.",
            "baseline": "Reset counter should be at least 30 minutes to maintain lockout effectiveness.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Account Lockout Policy.\n"
                "3. Set 'Reset account lockout counter after' to 30 minutes.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -LockoutObservationWindow 00:30:00"
            ),
        },
        "ADS-AGE-001": {
            "reason": "Minimum password age is {observed} days — users can change passwords immediately and cycle through history.",
            "baseline": "Minimum password age should be at least 1 day to prevent password history bypass.",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Password Policy.\n"
                "3. Set 'Minimum password age' to 1 day.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -MinPasswordAge 1.00:00:00"
            ),
        },
        "ADS-AGE-002": {
            "reason": "Maximum password age is {observed} days.",
            "baseline": "Maximum password age should be 60-90 days (or per organizational policy).",
            "fix": (
                "1. Open GPMC → Edit Default Domain Policy.\n"
                "2. Navigate to: Account Policies → Password Policy.\n"
                "3. Set 'Maximum password age' to 90 days.\n"
                "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity {domain} -MaxPasswordAge 90.00:00:00"
            ),
        },
        "ADS-ENUM-DELEG-001": {
            "reason": "{observed} objects have unconstrained delegation enabled. Any TGT presented to these hosts is cached and reusable by an attacker.",
            "baseline": "Only Domain Controllers should have unconstrained delegation. All other systems must use constrained delegation or RBCD.",
            "fix": (
                "1. Identify all non-DC systems with unconstrained delegation:\n"
                "   Get-ADComputer -Filter {TrustedForDelegation -eq $true} -Properties TrustedForDelegation\n"
                "2. Remove unconstrained delegation:\n"
                "   Set-ADComputer <ComputerName> -TrustedForDelegation $false\n"
                "3. Configure constrained delegation or RBCD for required services.\n"
                "4. Add all privileged accounts to the 'Protected Users' security group.\n"
                "5. Set 'Account is sensitive and cannot be delegated' on all admin accounts:\n"
                "   Set-ADUser <AdminUser> -AccountNotDelegated $true"
            ),
        },
        "ADS-ENUM-PRIV-001": {
            "reason": "Domain Admins has {observed} enabled members, exceeding the threshold of {expected}.",
            "baseline": "Domain Admins should have no more than 5 members. Each DA account is a Tier-0 asset that multiplies the attack surface.",
            "fix": (
                "1. List current Domain Admin members:\n"
                "   Get-ADGroupMember 'Domain Admins' | Select Name, SamAccountName, Enabled\n"
                "2. For each member, verify documented business justification.\n"
                "3. Remove accounts that do not require persistent DA:\n"
                "   Remove-ADGroupMember 'Domain Admins' -Members <UserName>\n"
                "4. Implement just-in-time (JIT) privileged access via PAM or PIM.\n"
                "5. Deploy Privileged Access Workstations (PAWs) for remaining DA accounts.\n"
                "6. Enable 'Account is sensitive and cannot be delegated' on all DA accounts."
            ),
        },
        "ADS-ENUM-PWD-002": {
            "reason": "{observed} enabled accounts have the PASSWD_NOTREQD flag set, meaning they may have blank passwords.",
            "baseline": "Zero accounts should have PASSWD_NOTREQD. Every account must have a password that meets complexity requirements.",
            "fix": (
                "1. Identify affected accounts:\n"
                "   Get-ADUser -Filter {PasswordNotRequired -eq $true -and Enabled -eq $true}\n"
                "2. Clear the PASSWD_NOTREQD flag immediately:\n"
                "   Get-ADUser -Filter {PasswordNotRequired -eq $true} | Set-ADUser -PasswordNotRequired $false\n"
                "3. Force a password reset on all affected accounts:\n"
                "   Get-ADUser -Filter {PasswordNotRequired -eq $true} | Set-ADUser -ChangePasswordAtLogon $true\n"
                "4. Investigate how the flag was set (misconfigured provisioning, legacy migration).\n"
                "5. Add monitoring for future PASSWD_NOTREQD changes via audit policy."
            ),
        },
        "ADS-ENUM-COMP-002": {
            "reason": "{observed} of the enabled computers ({pct_no_laps}) do not have LAPS deployed.",
            "baseline": "100% of domain-joined computers should have LAPS deployed to ensure unique local admin passwords.",
            "fix": (
                "1. Install Windows LAPS (or legacy Microsoft LAPS) on the domain:\n"
                "   Update-LapsADSchema\n"
                "2. Create a GPO to enable LAPS:\n"
                "   - Computer Configuration → Administrative Templates → LAPS\n"
                "   - Enable 'Configure password backup directory' → Active Directory\n"
                "   - Set password complexity and age policy\n"
                "3. Link the GPO to all computer OUs.\n"
                "4. Verify deployment:\n"
                "   Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime | "
                "Where {$_.'ms-Mcs-AdmPwdExpirationTime' -eq $null}\n"
                "5. Restrict LAPS password read access to authorized admin groups only."
            ),
        },
        "ADS-ENUM-KERB-001": {
            "reason": "{observed} enabled user accounts have Service Principal Names (SPNs) set, making them vulnerable to offline Kerberos ticket cracking (Kerberoasting).",
            "baseline": "Zero user accounts should have SPNs. Service accounts should use Group Managed Service Accounts (gMSAs) which auto-rotate 120-character passwords.",
            "fix": (
                "1. Identify all Kerberoastable accounts:\n"
                "   Get-ADUser -Filter {ServicePrincipalName -ne '$null' -and Enabled -eq $true} "
                "-Properties ServicePrincipalName | Select Name, ServicePrincipalName\n"
                "2. For each account, evaluate migration to gMSA:\n"
                "   New-ADServiceAccount -Name <gMSA_Name> -DNSHostName <host.domain.com> "
                "-PrincipalsAllowedToRetrieveManagedPassword <ComputerGroup>\n"
                "3. For accounts that must keep SPNs:\n"
                "   - Set a 25+ character random password\n"
                "   - Enable AES-only Kerberos encryption:\n"
                "     Set-ADUser <Account> -KerberosEncryptionType AES128,AES256\n"
                "   - Remove RC4 support\n"
                "4. Remove unnecessary SPNs:\n"
                "   Set-ADUser <Account> -ServicePrincipalNames @{Remove='<SPN>'}\n"
                "5. Monitor for new SPN registrations via audit logs (Event ID 4742)."
            ),
        },
        "ADS-ENUM-PRIV-002-ADMINISTRATORS": {
            "reason": "The built-in Administrators group contains nested groups instead of direct user members, obscuring the true scope of administrative access.",
            "baseline": "Privileged groups should contain only direct user members. Nested groups make access reviews unreliable and can hide unintended privilege escalation paths.",
            "fix": (
                "1. List nested groups in Administrators:\n"
                "   Get-ADGroupMember 'Administrators' | Where {$_.objectClass -eq 'group'}\n"
                "2. For each nested group, enumerate its effective members:\n"
                "   Get-ADGroupMember '<NestedGroup>' -Recursive\n"
                "3. Remove nested groups from Administrators:\n"
                "   Remove-ADGroupMember 'Administrators' -Members '<NestedGroupDN>'\n"
                "4. Add only the required individual users directly:\n"
                "   Add-ADGroupMember 'Administrators' -Members '<UserDN>'\n"
                "5. Document the business justification for each direct member."
            ),
        },
        "ADS-ENUM-PWD-001": {
            "reason": "{observed} enabled accounts have 'Password Never Expires' set, exempting them from password rotation policy.",
            "baseline": "Zero accounts should have PasswordNeverExpires unless they are gMSAs (which handle their own rotation). All other accounts must comply with the password age policy.",
            "fix": (
                "1. Identify affected accounts:\n"
                "   Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} "
                "-Properties PasswordNeverExpires, PasswordLastSet\n"
                "2. For service accounts: migrate to gMSAs (auto-rotate passwords).\n"
                "3. For user accounts: remove the flag:\n"
                "   Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} | "
                "Set-ADUser -PasswordNeverExpires $false\n"
                "4. Set maximum password age in Default Domain Policy (e.g. 90 days).\n"
                "5. Document exceptions with risk acceptance from management."
            ),
        },
        "ADS-ENUM-STALE-001": {
            "reason": "{observed} enabled accounts have not logged in for over 90 days.",
            "baseline": "Zero enabled accounts should be inactive for more than 90 days. Stale accounts increase the attack surface for credential stuffing.",
            "fix": (
                "1. Export stale accounts:\n"
                "   Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Select Name, LastLogonDate, Enabled\n"
                "2. Send the list to department managers for validation.\n"
                "3. Disable confirmed stale accounts:\n"
                "   Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Disable-ADAccount\n"
                "4. Move to 'Disabled Users' OU for 30-day retention.\n"
                "5. Delete after retention period with no reactivation request.\n"
                "6. Implement automated staleness detection (e.g. weekly scheduled task)."
            ),
        },
        "ADS-ENUM-STALE-002": {
            "reason": "{observed} enabled accounts have not logged in for over 180 days — these are prime targets for credential attacks.",
            "baseline": "Zero accounts should be dormant for over 180 days. These accounts represent severe risk.",
            "fix": (
                "1. Immediately disable all dormant accounts:\n"
                "   Search-ADAccount -AccountInactive -TimeSpan 180.00:00:00 -UsersOnly | Disable-ADAccount\n"
                "2. Notify account owners and business unit managers.\n"
                "3. After 30-day grace period, delete accounts with no justification.\n"
                "4. Implement automated dormancy detection as a scheduled task."
            ),
        },
        "ADS-ENUM-STALE-003": {
            "reason": "{observed} enabled accounts have never been used (zero logon history).",
            "baseline": "No enabled accounts should exist without having been used. These may be orphaned from provisioning or test accounts left active.",
            "fix": (
                "1. Identify never-used accounts:\n"
                "   Get-ADUser -Filter {Enabled -eq $true -and logonCount -eq 0} -Properties logonCount, whenCreated\n"
                "2. Check provisioning records — were these accounts requested?\n"
                "3. Disable accounts with no business owner:\n"
                "   Get-ADUser -Filter {Enabled -eq $true -and logonCount -eq 0} | Disable-ADAccount\n"
                "4. Review provisioning workflows for cleanup gaps."
            ),
        },
        "ADS-ENUM-KERB-002": {
            "reason": "{observed} accounts have Kerberos pre-authentication disabled, allowing attackers to request AS-REP tickets without authentication.",
            "baseline": "Zero accounts should have 'Do not require Kerberos preauthentication' enabled.",
            "fix": (
                "1. Identify affected accounts:\n"
                "   Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true -and Enabled -eq $true}\n"
                "2. Enable pre-authentication:\n"
                "   Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | "
                "Set-ADAccountControl -DoesNotRequirePreAuth $false\n"
                "3. Investigate why pre-auth was disabled (legacy app compatibility?).\n"
                "4. Force password reset on all affected accounts."
            ),
        },
        "ADS-ENUM-COMP-003": {
            "reason": "{observed} computers are running unsupported operating systems that no longer receive security patches.",
            "baseline": "Zero production systems should run unsupported OS. All systems must be on a supported, actively patched version.",
            "fix": (
                "1. Identify unsupported systems:\n"
                "   Get-ADComputer -Filter {Enabled -eq $true} -Properties OperatingSystem | "
                "Where {$_.OperatingSystem -match '2008|2003|XP|Vista|Windows 7'}\n"
                "2. Plan migration or decommission for each system.\n"
                "3. If immediate migration isn't possible:\n"
                "   - Isolate in a restricted VLAN with no internet access\n"
                "   - Apply compensating controls (application whitelisting, enhanced monitoring)\n"
                "   - Document formal risk acceptance from management\n"
                "4. Set a hard deadline for decommission (max 90 days)."
            ),
        },
        "ADS-ENUM-TRUST-001": {
            "reason": "SID filtering is disabled on the trust to {target}, allowing SID history injection from the trusted domain.",
            "baseline": "SID filtering (quarantine) must be enabled on all inter-domain and inter-forest trusts.",
            "fix": (
                "1. Enable SID filtering on the trust:\n"
                "   netdom trust {source} /domain:{target} /quarantine:yes\n"
                "2. Test application compatibility — some legacy apps use SID history.\n"
                "3. For forest trusts, also enable selective authentication:\n"
                "   netdom trust {source} /domain:{target} /SelectiveAuth:yes\n"
                "4. Monitor for trust configuration changes via audit logs."
            ),
        },
        "ADS-ENUM-PWD-003": {
            "reason": "{observed} accounts may have credentials stored in their AD description field, readable by all authenticated domain users.",
            "baseline": "Zero accounts should have credentials in any LDAP attribute. Passwords must be stored only in approved vaults.",
            "fix": (
                "1. Identify accounts with potential credentials in descriptions:\n"
                "   Get-ADUser -Filter * -Properties Description | "
                "Where {$_.Description -match 'pass|pwd|cred|secret'}\n"
                "2. Remove credentials from all description fields.\n"
                "3. Rotate the exposed passwords immediately.\n"
                "4. Store credentials in an approved secrets vault (CyberArk, HashiCorp, Azure Key Vault).\n"
                "5. Add monitoring for description field changes (Event ID 4738)."
            ),
        },
        "ADS-ENUM-DELEG-002": {
            "reason": "{observed} constrained delegation entries target sensitive DC services (LDAP, CIFS, HTTP).",
            "baseline": "No constrained delegation should target Domain Controller services. Use RBCD for cross-service delegation.",
            "fix": (
                "1. Identify risky delegations:\n"
                "   Get-ADComputer -Filter {msDS-AllowedToDelegateTo -ne '$null'} "
                "-Properties msDS-AllowedToDelegateTo\n"
                "2. Remove delegation to DC services:\n"
                "   Set-ADComputer <Name> -Clear msDS-AllowedToDelegateTo\n"
                "3. Reconfigure using Resource-Based Constrained Delegation (RBCD).\n"
                "4. Restrict delegation targets to minimum required SPNs only."
            ),
        },
        "ADS-GPO-009": {
            "reason": "GPO link assignments could not be verified as authorized — GPOs are linked to OUs but authorization records are not available via LDAP.",
            "baseline": "All GPO link assignments should be documented and periodically reviewed. Unauthorized GPO links can push malicious policy to any OU.",
            "fix": (
                "1. Review all GPO links:\n"
                "   Get-GPInheritance -Target 'DC=<domain>,DC=<tld>' | Select GpoLinks\n"
                "2. For each linked GPO, verify it was authorized by IT management.\n"
                "3. Remove unauthorized or orphaned GPO links:\n"
                "   Remove-GPLink -Name '<GPO Name>' -Target '<OU DN>'\n"
                "4. Implement a change management process for GPO modifications.\n"
                "5. Enable GPO change auditing (Event IDs 5136, 5137)."
            ),
        },
        "ADS-GPO-013": {
            "reason": "GPO deployment validation could not be confirmed — there is no evidence that deployed policies match approved configurations.",
            "baseline": "Every GPO deployment should be validated against approved change requests and tested before broad rollout.",
            "fix": (
                "1. Export current GPO settings for review:\n"
                "   Get-GPOReport -All -ReportType HTML -Path 'C:\\GPOReports\\AllGPOs.html'\n"
                "2. Compare deployed settings against the approved security baseline.\n"
                "3. Implement a GPO testing process:\n"
                "   - Create a test OU with representative systems\n"
                "   - Link new/changed GPOs to test OU first\n"
                "   - Validate for 1 week before broad deployment\n"
                "4. Document validation results for each change."
            ),
        },
        "ADS-SVC-002": {
            "reason": "No Group Managed Service Accounts (gMSAs) detected. Service accounts are using static passwords that must be manually rotated.",
            "baseline": "All service accounts should be migrated to gMSAs where the application supports it. gMSAs auto-rotate 120-character passwords every 30 days.",
            "fix": (
                "1. Create the KDS Root Key (one-time, domain-wide):\n"
                "   Add-KdsRootKey -EffectiveImmediately\n"
                "2. For each service account, create a gMSA:\n"
                "   New-ADServiceAccount -Name 'gMSA_ServiceName' "
                "-DNSHostName 'gMSA_ServiceName.<domain.com>' "
                "-PrincipalsAllowedToRetrieveManagedPassword 'ServerGroup'\n"
                "3. Install the gMSA on target servers:\n"
                "   Install-ADServiceAccount -Identity 'gMSA_ServiceName'\n"
                "4. Update the service to run as the gMSA.\n"
                "5. Document exceptions for applications that cannot use gMSA."
            ),
        },
    }

    def _safe_subst(template: str, **kwargs: str) -> str:
        """Replace {key} placeholders without touching PowerShell {filter} blocks.

        Only replaces exact matches for known keys — leaves all other
        curly-brace content (like PowerShell ``-Filter {Enabled -eq $true}``)
        untouched.  This avoids the ``KeyError`` that ``str.format()`` raises
        when it encounters unknown placeholders.
        """
        result = template
        for key, value in kwargs.items():
            result = result.replace("{" + key + "}", str(value) if value is not None else "N/A")
        return result

    for finding in findings:
        if finding.status != Status.FAIL:
            continue

        fid = finding.finding_id
        # Match exact ID first, then try prefix match for dynamic IDs
        # like ADS-ENUM-PRIV-002-ADMINISTRATORS or ADS-ENUM-TRUST-001-domain.com
        info = detailed.get(fid)
        if info is None:
            # Try matching the finding ID against known keys as prefixes.
            # E.g. key "ADS-ENUM-PRIV-002-ADMINISTRATORS" matches finding
            # "ADS-ENUM-PRIV-002-ADMINISTRATORS", and key "ADS-ENUM-TRUST-001"
            # matches "ADS-ENUM-TRUST-001-dc.example.com" but NOT
            # "ADS-ENUM-TRUST-003-dc.example.com".
            best_match = None
            best_len = 0
            for key, val in detailed.items():
                if fid.startswith(key) and len(key) > best_len:
                    best_match = val
                    best_len = len(key)
            info = best_match

        if info is None:
            continue

        obs = finding.observed_value
        exp = finding.expected_value
        dom = finding.domain if hasattr(finding, "domain") else "example.com"

        # Build enriched remediation — safe substitution that ignores
        # PowerShell curly-brace filter blocks.
        reason = _safe_subst(
            info["reason"],
            observed=obs, expected=exp, domain=dom,
            target=str(obs) if obs else "", source=dom,
            pct_no_laps="",
        )

        baseline_text = info["baseline"]
        fix_text = _safe_subst(
            info["fix"],
            domain=dom, target=str(obs) if obs else "",
            source=dom,
        )

        finding.description = reason
        finding.impact = baseline_text
        finding.remediation = fix_text


def enumerate(
    server: Annotated[
        str,
        typer.Option("--server", "-s", help="Domain controller hostname or IP."),
    ],
    domain: Annotated[
        str,
        typer.Option("--domain", "-d", help="Target AD domain FQDN."),
    ],
    username: Annotated[
        str,
        typer.Option("--username", "-u", help="Bind account (DOMAIN\\\\user or user@domain)."),
    ],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Export enumeration results to JSON."),
    ],
    port: Annotated[
        int,
        typer.Option("--port", help="LDAP port (636 for LDAPS, 389 for StartTLS)."),
    ] = 636,
    use_ssl: Annotated[
        bool,
        typer.Option("--ssl/--no-ssl", help="Use LDAPS (default: true)."),
    ] = True,
    use_start_tls: Annotated[
        bool,
        typer.Option("--start-tls", help="Use StartTLS instead of LDAPS."),
    ] = False,
    collect_sessions: Annotated[
        bool,
        typer.Option("--sessions", help="Collect user sessions (requires admin)."),
    ] = False,
    skip_acls: Annotated[
        bool,
        typer.Option("--skip-acls", help="Skip ACL enumeration."),
    ] = False,
    skip_adcs: Annotated[
        bool,
        typer.Option("--skip-adcs", help="Skip ADCS template enumeration."),
    ] = False,
    assess: Annotated[
        bool,
        typer.Option("--assess/--no-assess", help="Run full security assessment."),
    ] = True,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", "-b", help="Custom JSON security baseline."),
    ] = None,
    report: Annotated[
        Path | None,
        typer.Option("--report", "-r", help="Export assessment report (JSON or HTML)."),
    ] = None,
    password: Annotated[
        str | None,
        typer.Option(
            "--password", "-p",
            help="LDAP bind password (use env var ADSENTINEL_LDAP_PASSWORD or interactive prompt instead).",
        ),
    ] = None,
) -> None:
    """Enumerate AD objects via LDAP, run all 150+ controls, map compliance, and report."""

    # Password priority: --password flag → env var → interactive prompt
    bind_password = password or os.environ.get("ADSENTINEL_LDAP_PASSWORD", "")

    if not bind_password:
        bind_password = typer.prompt(
            "LDAP bind password",
            hide_input=True,
        )

    if not bind_password:
        console.print("LDAP bind password is required.", style="red")
        raise typer.Exit(code=2)

    password = bind_password

    try:
        from adsentinel.collectors.enumeration.ldap_collector import (
            LDAPConnectionConfig,
            LDAPEnumerationCollector,
        )
    except ImportError:
        console.print(
            "ldap3 is required for enumeration. "
            "Install it with: pip install ldap3",
            style="red",
        )
        raise typer.Exit(code=2) from None

    config = LDAPConnectionConfig(
        server=server,
        domain=domain,
        username=username,
        port=port,
        use_ssl=use_ssl,
        use_start_tls=use_start_tls,
        authorization_reference="LIVE-LDAP-ASSESSMENT",
        collect_sessions=collect_sessions,
        collect_acls=not skip_acls,
        collect_adcs=not skip_adcs,
    )

    console.print(
        Panel.fit(
            "[bold green]ADSentinel — Active Directory Assessment[/bold green]\n"
            "[dim]By: 0xploitNinja[/dim]\n"
            f"Target: {server} ({domain})\n"
            f"Account: {username}",
            border_style="green",
        )
    )

    # ----------------------------------------------------------------
    # Phase 1: LDAP Enumeration
    # ----------------------------------------------------------------
    console.print("\n[bold]Phase 1:[/bold] Enumerating AD objects via LDAP...")

    try:
        collector = LDAPEnumerationCollector(config)
        collector.connect(password=password)

        console.print("Connected. Enumerating...", style="green")

        enum_result = collector.collect()

        # Phase 1b: Collect domain-level policy attributes
        console.print("Collecting domain security policies...", style="green")

        from adsentinel.collectors.enumeration.ldap_collector import (
            _domain_to_base_dn,
        )
        from adsentinel.collectors.enumeration.policy_collector import (
            collect_domain_policy,
            enrich_config_from_enumeration,
        )

        base_dn = _domain_to_base_dn(domain)
        domain_config, policy_warnings = collect_domain_policy(
            collector._connection, base_dn, domain,
        )
        enum_result.warnings.extend(policy_warnings)

        # Show what domain policy collected
        policy_data = domain_config.assessment_data()
        pwd = policy_data.get("password_policy", {})
        lck = policy_data.get("account_lockout_policy", {})
        if pwd.get("minimum_password_length") is not None:
            console.print(
                f"  Password policy: min_length={pwd.get('minimum_password_length')}, "
                f"complexity={pwd.get('complexity_enabled')}, "
                f"history={pwd.get('password_history_count')}",
                style="green",
            )
        else:
            console.print(
                "  Warning: Domain password policy not retrieved",
                style="yellow",
            )
        if lck.get("lockout_threshold") is not None:
            console.print(
                f"  Lockout policy: threshold={lck.get('lockout_threshold')}, "
                f"duration={lck.get('lockout_duration_minutes')}min",
                style="green",
            )

        # Enrich config with facts derived from enumeration
        domain_config = enrich_config_from_enumeration(
            domain_config, enum_result,
        )

        collector.disconnect()

    except CollectionError as exc:
        console.print(str(exc), style="red", markup=False)
        raise typer.Exit(code=2) from None

    # Display enumeration summary
    summary = enum_result.summary()

    summary_table = Table(title="Enumeration Summary")
    summary_table.add_column("Object Type")
    summary_table.add_column("Count", justify="right")

    type_keys = [
        ("Users", "users"), ("Groups", "groups"),
        ("Computers", "computers"), ("GPOs", "gpos"),
        ("OUs", "ous"), ("Trusts", "trusts"),
        ("ACL Entries", "acl_entries"),
        ("Certificate Templates", "certificate_templates"),
        ("Enterprise CAs", "enterprise_cas"),
        ("Sessions", "sessions"),
    ]

    for label, key in type_keys:
        count = summary.get(key, 0)
        style = "green" if count > 0 else "dim"
        summary_table.add_row(label, f"[{style}]{count}[/]")

    summary_table.add_row(
        "[bold]Total Objects[/bold]",
        f"[bold]{summary['total_objects']}[/bold]",
    )

    console.print(summary_table)

    for warning in enum_result.warnings:
        console.print(f"Warning: {warning}", style="yellow", markup=False)

    # Export raw enumeration data
    try:
        if output.suffix.lower() != ".json":
            raise ValueError("Enumeration output must be JSON.")

        output.parent.mkdir(parents=True, exist_ok=True)

        # Remove existing file if it exists (re-runs)
        if output.exists():
            output.unlink()

        payload = enum_result.model_dump_json(indent=2)

        with output.open("w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.write("\n")

        console.print(
            f"Enumeration exported: {output}",
            style="green",
            markup=False,
        )
    except (OSError, ValueError) as exc:
        console.print(
            f"Unable to export enumeration: {exc}",
            style="red",
            markup=False,
        )
        raise typer.Exit(code=2) from None

    if not assess:
        return

    # ----------------------------------------------------------------
    # Phase 2: Full Security Assessment (all 150+ controls)
    # ----------------------------------------------------------------
    console.print(
        "\n[bold]Phase 2:[/bold] Running all security controls..."
    )

    from adsentinel.collectors.baseline_import import (
        BaselineImportError,
        load_baseline,
    )
    from adsentinel.core.engine import AssessmentEngine
    from adsentinel.core.models import Status
    from adsentinel.core.registry import build_engine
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

    # Load baseline
    try:
        policy_baseline = (
            load_baseline(baseline) if baseline is not None else None
        )
    except BaselineImportError as exc:
        console.print(str(exc), style="red", markup=False)
        raise typer.Exit(code=2) from None

    # Build the full 150-control engine
    full_engine = build_engine(policy_baseline)

    # Run existing 150+ controls against the domain configuration
    config_data = domain_config.assessment_data()
    policy_result = full_engine.run(domain, config_data)

    console.print(
        f"  Policy controls assessed: {policy_result.total_checks}"
    )

    # Build the enumeration-specific engine
    enum_engine = AssessmentEngine()
    enum_engine.register(StaleAccountAudit())
    enum_engine.register(KerberosAttackSurfaceAudit())
    enum_engine.register(DelegationAbuseAudit())
    enum_engine.register(PrivilegedGroupAudit())
    enum_engine.register(PasswordHygieneAudit())
    enum_engine.register(ADCSMisconfigurationAudit())
    enum_engine.register(TrustSecurityAudit())
    enum_engine.register(ComputerHygieneAudit())

    # Run enumeration-specific modules
    enum_assessment = enum_engine.run(
        domain,
        {"enumeration_result": enum_result},
    )

    console.print(
        f"  Enumeration controls assessed: {enum_assessment.total_checks}"
    )

    # Merge all findings into a single assessment result
    from adsentinel.core.models import AssessmentResult

    combined = AssessmentResult(
        assessment_id=policy_result.assessment_id,
        domain=domain,
    )
    combined.findings.extend(policy_result.findings)
    combined.findings.extend(enum_assessment.findings)

    # ----------------------------------------------------------------
    # Enrich failed findings with detailed context:
    #   WHY it failed → WHAT should be in place → HOW to fix it
    # ----------------------------------------------------------------
    _enrich_remediation(combined.findings, enum_result)

    # ----------------------------------------------------------------
    # Filter: keep only technical controls verifiable from LDAP.
    # Remove governance/manual attestation controls that can't be
    # automated — this is a technical assessment tool, not GRC.
    # ----------------------------------------------------------------

    # Technical control prefixes (keep these)
    technical_prefixes = (
        # Password & lockout policy (from domain object)
        "ADS-PWD-", "ADS-LCK-", "ADS-AGE-",
        # All enumeration-based controls
        "ADS-ENUM-",
    )

    # Controls that are technical only when they have observed data
    # (from the enriched config — not governance attestations)
    technical_ids = set()
    for finding in combined.findings:
        fid = finding.finding_id
        # Keep if it's a technical prefix
        if any(fid.startswith(p) for p in technical_prefixes):
            technical_ids.add(fid)
            continue
        # Keep if the control was actually assessed with real data
        # (observed_value is not None = we got data from LDAP)
        if finding.status in (Status.PASS, Status.FAIL) and finding.observed_value is not None:
            technical_ids.add(fid)

    # Also keep enumeration controls that passed (clean bill)
    for finding in combined.findings:
        if finding.finding_id.startswith("ADS-ENUM-"):
            technical_ids.add(finding.finding_id)

    # Filter to only technical findings
    # (N/A for non-existent services like ADCS is handled by the
    #  assessment modules themselves — they emit N/A findings directly)
    technical_findings = []
    for finding in combined.findings:
        fid = finding.finding_id

        # Keep only technical controls
        if fid in technical_ids:
            technical_findings.append(finding)

    combined.findings = technical_findings

    console.print(
        f"  Technical controls retained: {len(technical_findings)} "
        f"(governance/manual controls excluded)"
    )

    console.print(
        f"  [bold]Total controls: {combined.total_checks}[/bold]"
    )

    # ----------------------------------------------------------------
    # Phase 3: Compliance Framework Mapping
    # ----------------------------------------------------------------
    console.print(
        "\n[bold]Phase 3:[/bold] Mapping to compliance frameworks..."
    )

    from importlib.resources import files as pkg_files

    from adsentinel.compliance.loader import (
        ComplianceCatalogError,
        load_default_catalog,
        parse_catalog,
    )
    from adsentinel.compliance.mapper import ComplianceMapper
    from adsentinel.compliance.models import ComplianceCatalog

    try:
        # Load both the default (150 controls) and enumeration catalogs
        catalog = load_default_catalog()

        # Load supplemental enumeration catalog
        try:
            enum_resource = pkg_files("adsentinel.compliance").joinpath(
                "catalogs", "enumeration.json",
            )
            with enum_resource.open("rb") as ef:
                enum_catalog = parse_catalog(ef.read())

            # Merge: combine mappings from both catalogs
            merged_mappings = dict(catalog.mappings)
            merged_mappings.update(enum_catalog.mappings)

            catalog = ComplianceCatalog(
                schema_version="1.0",
                catalog_version=f"{catalog.catalog_version}+enum",
                mappings=merged_mappings,
            )
        except (OSError, ComplianceCatalogError):
            pass  # Continue with default catalog only

        mapper = ComplianceMapper(catalog)

        # Enrich findings with compliance references
        combined = mapper.enrich(combined)

        mapping = combined.compliance_summary

        console.print(
            f"  Catalog: {mapping.get('catalog_version', 'N/A')}"
        )
        console.print(
            f"  Mapped controls: {mapping.get('mapped_controls', 0)}/"
            f"{mapping.get('total_controls', 0)}"
        )
        console.print(
            f"  Coverage: {mapping.get('mapping_coverage', 'N/A')}%"
        )

        frameworks = mapping.get("frameworks", {})
        if frameworks:
            fw_table = Table(title="Compliance Framework Coverage")
            fw_table.add_column("Framework")
            fw_table.add_column("Mapped Controls", justify="right")

            for fw_name, count in sorted(frameworks.items()):
                fw_table.add_row(fw_name, str(count))

            console.print(fw_table)

    except (ComplianceCatalogError, ValueError) as exc:
        console.print(
            f"Compliance mapping unavailable: {exc}",
            style="yellow",
            markup=False,
        )

    # ----------------------------------------------------------------
    # Phase 4: Display Results
    # ----------------------------------------------------------------
    console.print(
        "\n[bold]Phase 4:[/bold] Assessment results"
    )

    styles = {
        "Pass": "green",
        "Fail": "red",
        "Not Assessed": "yellow",
        "Not Applicable": "dim",
        "Error": "red",
    }

    # Summary metrics
    metrics_table = Table(title="Assessment Summary")
    metrics_table.add_column("Metric")
    metrics_table.add_column("Value", justify="right")

    score = combined.security_score
    completeness = combined.assessment_completeness

    metrics_table.add_row("Total Controls", str(combined.total_checks))
    metrics_table.add_row("[green]Passed[/green]", str(combined.passed_checks))
    metrics_table.add_row("[red]Failed[/red]", str(combined.failed_checks))
    metrics_table.add_row(
        "Not Assessed",
        str(sum(1 for f in combined.findings if f.status == Status.NOT_ASSESSED)),
    )
    metrics_table.add_row(
        "Control Pass Rate",
        f"{score}%" if score is not None else "N/A",
    )
    metrics_table.add_row(
        "Assessment Completeness",
        f"{completeness}%" if completeness is not None else "N/A",
    )

    console.print(metrics_table)

    # Failed findings table
    failed_findings = [
        f for f in combined.findings if f.status == Status.FAIL
    ]

    if failed_findings:
        fail_table = Table(title=f"Failed Controls ({len(failed_findings)})")
        fail_table.add_column("ID")
        fail_table.add_column("Finding")
        fail_table.add_column("Severity")
        fail_table.add_column("Frameworks")

        for finding in sorted(
            failed_findings,
            key=lambda f: (
                ["Critical", "High", "Medium", "Low", "Informational"].index(
                    f.severity.value
                ),
                f.finding_id,
            ),
        ):
            fw_list = ", ".join(sorted({
                ref.framework for ref in finding.compliance
            })) if finding.compliance else "—"

            fail_table.add_row(
                finding.finding_id,
                finding.title,
                f"[{styles.get(finding.severity.value, 'white')}]"
                f"{finding.severity.value}[/]",
                fw_list,
            )

        console.print(fail_table)

        # Remediation worklist
        console.print(
            Panel.fit(
                "[bold yellow]Remediation Worklist[/bold yellow]",
                border_style="yellow",
            )
        )

        for finding in sorted(
            failed_findings,
            key=lambda f: (
                ["Critical", "High", "Medium", "Low", "Informational"].index(
                    f.severity.value
                ),
                f.finding_id,
            ),
        ):
            console.print(
                f"\n[bold]{finding.finding_id}[/bold] — "
                f"[{styles.get(finding.severity.value, 'white')}]"
                f"{finding.severity.value}[/]"
            )
            console.print(f"  {finding.title}", markup=False)
            if finding.remediation:
                console.print(
                    f"  Remediation:\n    {finding.remediation}",
                    markup=False,
                )
            if finding.verification:
                console.print(
                    f"  Verification: {finding.verification}",
                    markup=False,
                )
    else:
        console.print(
            "[green]No failed controls — all controls passed.[/green]"
        )

    # ----------------------------------------------------------------
    # Phase 5: Export Report
    # ----------------------------------------------------------------
    if report is not None:
        console.print(
            f"\n[bold]Phase 5:[/bold] Exporting report to {report}..."
        )

        try:
            report.parent.mkdir(parents=True, exist_ok=True)

            # Remove existing report (re-runs)
            if report.exists():
                report.unlink()

            extension = report.suffix.lower()

            if extension == ".json":
                report_data = {
                    "assessment_id": combined.assessment_id,
                    "domain": domain,
                    "timestamp": combined.timestamp.isoformat(),
                    "total_checks": combined.total_checks,
                    "passed": combined.passed_checks,
                    "failed": combined.failed_checks,
                    "security_score": combined.security_score,
                    "assessment_completeness": combined.assessment_completeness,
                    "compliance_summary": combined.compliance_summary,
                    "findings": [
                        f.model_dump(mode="json")
                        for f in combined.findings
                    ],
                    "enumeration_summary": summary,
                }

                with report.open("w", encoding="utf-8") as handle:
                    json.dump(report_data, handle, indent=2, default=str)
                    handle.write("\n")

            elif extension == ".html":
                from adsentinel.reporting.html_report import (
                    export_html_report,
                )

                export_html_report(combined, report)

            else:
                raise ValueError(
                    "Unsupported report format. Use .json or .html."
                )

            console.print(
                f"Report exported: {report}",
                style="green",
                markup=False,
            )

        except FileExistsError:
            console.print(
                "Report already exists. Overwrite refused.",
                style="red",
            )
            raise typer.Exit(code=2) from None

        except (OSError, ValueError, Exception) as exc:
            console.print(
                f"Unable to export report: {exc}",
                style="red",
                markup=False,
            )
            raise typer.Exit(code=2) from None

    console.print(
        Panel.fit(
            "[bold green]Assessment Complete[/bold green]",
            border_style="green",
        )
    )
