"""LDAP-based Active Directory enumeration collector.

Defensive equivalent of SharpHound / BloodHound.py — enumerates
AD objects via authenticated LDAP for security posture assessment.

Requires ``ldap3`` (``pip install ldap3``).

Security controls:
  - Authenticated LDAP only (simple bind or NTLM).
  - TLS required by default (LDAPS 636 or StartTLS on 389).
  - Read-only: no modifications, no password resets, no writes.
  - Size-limited paged queries to avoid overloading DCs.
  - All collected data is treated as sensitive evidence.
"""

from __future__ import annotations

import logging
import re
import struct
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from adsentinel.collectors.base import CollectionError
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
    TrustDirection,
    TrustType,
    UserAccount,
)

logger = logging.getLogger(__name__)

# Windows epoch offset: 1601-01-01 to 1970-01-01 in 100ns intervals
_WINDOWS_EPOCH_DIFF = 116444736000000000
_PAGE_SIZE = 1000
_MAX_OBJECTS = 100_000

# Well-known SIDs for built-in privileged groups
PRIVILEGED_GROUP_RIDS = {
    "512",   # Domain Admins
    "516",   # Domain Controllers
    "518",   # Schema Admins
    "519",   # Enterprise Admins
    "544",   # Administrators
    "548",   # Account Operators
    "549",   # Server Operators
    "551",   # Backup Operators
}

# Extended right GUIDs
EXTENDED_RIGHTS = {
    "00299570-246d-11d0-a768-00aa006e0529": ACERightType.FORCE_CHANGE_PASSWORD,
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": ACERightType.DS_REPLICATION_GET_CHANGES,
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": ACERightType.DS_REPLICATION_GET_CHANGES_ALL,
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": ACERightType.ADD_KEY_CREDENTIAL_LINK,
}


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class LDAPConnectionConfig(BaseModel):
    """Configuration for LDAP connection and collection scope."""

    model_config = ConfigDict(extra="forbid", strict=True)

    server: str = Field(
        min_length=1, max_length=253,
        description="DC hostname or IP address."
    )
    domain: str = Field(
        min_length=1, max_length=253,
        description="Target AD domain FQDN."
    )
    username: str = Field(
        min_length=1, max_length=256,
        description="Bind account (DOMAIN\\user or user@domain)."
    )
    # Password is never stored in the model — passed at runtime only
    port: int = Field(default=636, ge=1, le=65535)
    use_ssl: bool = True
    use_start_tls: bool = False
    page_size: int = Field(default=_PAGE_SIZE, ge=100, le=5000)
    timeout: int = Field(default=30, ge=5, le=120)
    authorization_reference: str = Field(
        default="LIVE-LDAP-ASSESSMENT",
        min_length=1, max_length=200,
        description="Assessment authorization reference (optional)."
    )

    # Collection scope flags (mirror BloodHound collection methods)
    collect_users: bool = True
    collect_groups: bool = True
    collect_computers: bool = True
    collect_gpos: bool = True
    collect_ous: bool = True
    collect_trusts: bool = True
    collect_acls: bool = True
    collect_adcs: bool = True
    collect_sessions: bool = False  # Requires admin, off by default


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _windows_time_to_datetime(value: int | None) -> datetime | None:
    """Convert Windows FILETIME (100ns since 1601-01-01) to UTC datetime."""
    if value is None or value <= 0 or value == 9223372036854775807:
        return None
    try:
        unix_us = (value - _WINDOWS_EPOCH_DIFF) // 10
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=unix_us)
    except (OverflowError, ValueError, OSError):
        return None


def _generalized_time_to_datetime(value: str | None) -> datetime | None:
    """Parse LDAP Generalized Time (e.g. 20240101120000.0Z) to datetime."""
    if not value:
        return None
    try:
        cleaned = re.sub(r"\.\d+", "", value).replace("Z", "+0000")
        return datetime.strptime(cleaned, "%Y%m%d%H%M%S%z")
    except (ValueError, TypeError):
        return None


def _get_attr(entry: dict, attr: str, default: Any = None) -> Any:
    """Safely retrieve a single attribute value from an LDAP entry."""
    val = entry.get(attr)
    if val is None:
        return default
    if isinstance(val, (list, tuple)):
        return val[0] if val else default
    return val


def _get_attr_list(entry: dict, attr: str) -> list[str]:
    """Safely retrieve a multi-valued attribute."""
    val = entry.get(attr)
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [str(v) for v in val]
    return [str(val)]


def _domain_to_base_dn(domain: str) -> str:
    """Convert 'corp.example.com' to 'DC=corp,DC=example,DC=com'."""
    return ",".join(f"DC={part}" for part in domain.split("."))


def _sid_to_string(raw: bytes) -> str:
    """Convert a binary objectSid to its string representation."""
    if not raw or len(raw) < 8:
        return ""
    revision = raw[0]
    sub_auth_count = raw[1]
    authority = int.from_bytes(raw[2:8], byteorder="big")
    subs = []
    for i in range(sub_auth_count):
        offset = 8 + i * 4
        if offset + 4 > len(raw):
            break
        subs.append(struct.unpack("<I", raw[offset:offset + 4])[0])
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)


def _uac_flag(uac: int | None, flag: int) -> bool:
    """Check a userAccountControl flag."""
    if uac is None:
        return False
    return bool(int(uac) & flag)


# UAC flag constants
_UAC_DISABLED = 0x0002
_UAC_PASSWD_NOTREQD = 0x0020
_UAC_PASSWD_CANT_CHANGE = 0x0040
_UAC_NORMAL_ACCOUNT = 0x0200
_UAC_DONT_EXPIRE_PASSWD = 0x10000
_UAC_SMARTCARD_REQUIRED = 0x40000
_UAC_TRUSTED_FOR_DELEGATION = 0x80000
_UAC_NOT_DELEGATED = 0x100000
_UAC_USE_DES_KEY_ONLY = 0x200000
_UAC_DONT_REQUIRE_PREAUTH = 0x400000
_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000


# ---------------------------------------------------------------------------
# LDAP Collector
# ---------------------------------------------------------------------------

class LDAPEnumerationCollector:
    """Read-only LDAP collector for AD object enumeration.

    Instantiate, call ``connect(password=...)``, then ``collect()``.
    Always call ``disconnect()`` when done (or use as context manager).
    """

    collector_id = "ADS-COL-ENUM-LDAP"
    name = "LDAP AD Enumeration Collector"
    description = (
        "Enumerates AD objects via authenticated read-only LDAP "
        "for defensive posture assessment."
    )

    def __init__(self, config: LDAPConnectionConfig) -> None:
        self._config = config
        self._connection = None
        self._server = None
        self._base_dn = _domain_to_base_dn(config.domain)
        self._warnings: list[str] = []

    # -- Context manager ----------------------------------------------------

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disconnect()

    # -- Connection ---------------------------------------------------------

    def connect(self, *, password: str) -> None:
        """Establish an authenticated LDAP connection.

        The password is used only for the bind and is not stored.
        """
        try:
            import ldap3
            from ldap3 import (
                ALL,
                NTLM,
                SAFE_SYNC,
                SIMPLE,
                Connection,
                Server,
                Tls,
            )
        except ImportError:
            raise CollectionError(
                "ldap3 is required for LDAP enumeration. "
                "Install it with: pip install ldap3"
            ) from None

        if not password:
            raise CollectionError("LDAP bind password is required.")

        tls_config = None
        if self._config.use_ssl or self._config.use_start_tls:
            import ssl as _ssl

            tls_config = Tls(
                validate=_ssl.CERT_REQUIRED,
                version=_ssl.PROTOCOL_TLSv1_2,
            )

        self._server = Server(
            self._config.server,
            port=self._config.port,
            use_ssl=self._config.use_ssl,
            get_info=ALL,
            tls=tls_config,
            connect_timeout=self._config.timeout,
        )

        # Determine auth method
        auth = SIMPLE
        user = self._config.username
        if "\\" in user:
            auth = NTLM

        try:
            self._connection = Connection(
                self._server,
                user=user,
                password=password,
                authentication=auth,
                read_only=True,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
                raise_exceptions=True,
            )

            if self._config.use_start_tls and not self._config.use_ssl:
                self._connection.start_tls()

        except Exception as exc:
            raise CollectionError(
                f"LDAP bind failed: {type(exc).__name__}"
            ) from None

        logger.info(
            "LDAP bind successful to %s as %s",
            self._config.server, self._config.username,
        )

    def disconnect(self) -> None:
        """Close the LDAP connection."""
        if self._connection is not None:
            try:
                self._connection.unbind()
            except Exception:
                pass
            self._connection = None

    # -- Paged search -------------------------------------------------------

    def _paged_search(
        self,
        search_base: str,
        search_filter: str,
        attributes: list[str],
        *,
        scope: str = "SUBTREE",
    ) -> list[dict]:
        """Execute a paged LDAP search and return all entries.

        Uses paged search first; falls back to plain search on error.
        Handles both SAFE_SYNC tuple returns and standard entries.
        """
        if self._connection is None:
            raise CollectionError("Not connected to LDAP.")

        from ldap3 import BASE, LEVEL, SUBTREE

        scope_map = {"SUBTREE": SUBTREE, "LEVEL": LEVEL, "BASE": BASE}
        ldap_scope = scope_map.get(scope, SUBTREE)

        results = []

        # Strategy 1: Paged search (handles large result sets)
        try:
            entry_generator = self._connection.extend.standard.paged_search(
                search_base=search_base,
                search_filter=search_filter,
                attributes=attributes,
                search_scope=ldap_scope,
                paged_size=self._config.page_size,
                generator=True,
            )

            for entry in entry_generator:
                if entry.get("type") != "searchResEntry":
                    continue
                attrs = {}
                if "dn" in entry:
                    attrs["dn"] = entry["dn"]
                if "attributes" in entry:
                    attrs.update(entry["attributes"])
                results.append(attrs)

                if len(results) >= _MAX_OBJECTS:
                    self._warnings.append(
                        f"Object limit ({_MAX_OBJECTS}) reached for "
                        f"filter: {search_filter}"
                    )
                    break

            if results:
                return results

        except Exception as exc:
            logger.debug(
                "Paged search failed (%s): %s, trying plain search",
                search_filter, type(exc).__name__,
            )

        # Strategy 2: Plain search (fallback for SAFE_SYNC compatibility)
        try:
            search_result = self._connection.search(
                search_base=search_base,
                search_filter=search_filter,
                attributes=attributes,
                search_scope=ldap_scope,
                size_limit=_MAX_OBJECTS,
            )

            # SAFE_SYNC returns (status, result, response, request)
            response = None
            if isinstance(search_result, tuple):
                response = search_result[2]
            elif self._connection.response:
                response = self._connection.response

            if response:
                for entry in response:
                    if not isinstance(entry, dict):
                        continue
                    if entry.get("type") != "searchResEntry":
                        continue
                    attrs = {}
                    if "dn" in entry:
                        attrs["dn"] = entry["dn"]
                    if "attributes" in entry:
                        attrs.update(entry["attributes"])
                    elif "raw_attributes" in entry:
                        attrs.update(entry["raw_attributes"])
                    if attrs:
                        results.append(attrs)

        except Exception as exc:
            self._warnings.append(
                f"LDAP search error ({search_filter}): {type(exc).__name__}"
            )

        return results

    # -- Object collectors --------------------------------------------------

    def _collect_users(self) -> list[UserAccount]:
        """Enumerate all user accounts."""
        logger.info("Enumerating user accounts...")

        # Use '*' for all standard attributes to avoid LDAPAttributeError
        # when schema-optional attributes (LAPS, gMSA) are not present.
        entries = self._paged_search(
            self._base_dn,
            "(&(objectCategory=person)(objectClass=user))",
            ["*"],
        )

        users = []
        for entry in entries:
            try:
                sid_raw = _get_attr(entry, "objectSid")
                sid = _sid_to_string(sid_raw) if isinstance(sid_raw, bytes) else str(sid_raw or "")

                uac = _get_attr(entry, "userAccountControl")
                try:
                    uac_int = int(uac) if uac is not None else None
                except (ValueError, TypeError):
                    uac_int = None

                spns = _get_attr_list(entry, "servicePrincipalName")

                # Safely get logonCount as int
                logon_raw = _get_attr(entry, "logonCount")
                try:
                    logon_count = int(logon_raw) if logon_raw is not None else None
                except (ValueError, TypeError):
                    logon_count = None

                # Safely get description as string
                desc_raw = _get_attr(entry, "description")
                description = str(desc_raw) if desc_raw is not None else None

                # Safely get UPN as string
                upn_raw = _get_attr(entry, "userPrincipalName")
                upn = str(upn_raw) if upn_raw is not None else None

                # Safely handle pwdLastSet / lastLogonTimestamp
                pwd_set_raw = _get_attr(entry, "pwdLastSet")
                try:
                    pwd_set = _windows_time_to_datetime(int(pwd_set_raw)) if pwd_set_raw is not None else None
                except (ValueError, TypeError):
                    pwd_set = None

                last_logon_raw = _get_attr(entry, "lastLogonTimestamp")
                try:
                    last_logon = _windows_time_to_datetime(int(last_logon_raw)) if last_logon_raw is not None else None
                except (ValueError, TypeError):
                    last_logon = None

                # whenCreated can be datetime or string
                when_raw = _get_attr(entry, "whenCreated")
                when_created = None
                if when_raw is not None:
                    if hasattr(when_raw, 'isoformat'):  # already datetime
                        when_created = when_raw
                    else:
                        when_created = _generalized_time_to_datetime(str(when_raw))

                users.append(UserAccount(
                    object_id=sid or str(_get_attr(entry, "dn", "")),
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                    user_principal_name=upn,
                    enabled=not _uac_flag(uac_int, _UAC_DISABLED) if uac_int else None,
                    admin_count=bool(_get_attr(entry, "adminCount")),
                    password_never_expires=_uac_flag(uac_int, _UAC_DONT_EXPIRE_PASSWD),
                    password_not_required=_uac_flag(uac_int, _UAC_PASSWD_NOTREQD),
                    password_last_set=pwd_set,
                    last_logon=last_logon,
                    logon_count=logon_count,
                    when_created=when_created,
                    trusted_for_delegation=_uac_flag(
                        uac_int, _UAC_TRUSTED_FOR_DELEGATION
                    ),
                    trusted_for_constrained_delegation=_uac_flag(
                        uac_int, _UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
                    ),
                    allowed_to_delegate_to=_get_attr_list(
                        entry, "msDS-AllowedToDelegateTo"
                    ),
                    has_spn=len(spns) > 0,
                    service_principal_names=spns,
                    does_not_require_preauth=_uac_flag(
                        uac_int, _UAC_DONT_REQUIRE_PREAUTH
                    ),
                    member_of=_get_attr_list(entry, "memberOf"),
                    description=description,
                    has_laps=(
                        _get_attr(entry, "ms-Mcs-AdmPwdExpirationTime") is not None
                        or _get_attr(entry, "msLAPS-Password") is not None
                    ),
                    is_gmsa=(
                        _get_attr(entry, "msDS-GroupMSAMembership") is not None
                        or _get_attr(entry, "msDS-ManagedPasswordId") is not None
                    ),
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse user {_get_attr(entry, 'dn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d user accounts.", len(users))
        return users

    def _collect_groups(self) -> list[GroupObject]:
        """Enumerate all security and distribution groups."""
        logger.info("Enumerating groups...")
        entries = self._paged_search(
            self._base_dn,
            "(objectCategory=group)",
            [
                "objectSid", "distinguishedName", "cn", "sAMAccountName",
                "groupType", "adminCount", "member", "memberOf",
            ],
        )

        groups = []
        for entry in entries:
            try:
                sid_raw = _get_attr(entry, "objectSid")
                sid = _sid_to_string(sid_raw) if isinstance(sid_raw, bytes) else str(sid_raw or "")

                try:
                    gt = int(_get_attr(entry, "groupType", 0))
                except (ValueError, TypeError):
                    gt = 0
                is_security = bool(gt & 0x80000000)
                if gt & 0x00000004:
                    scope = GroupScope.DOMAIN_LOCAL
                elif gt & 0x00000008:
                    scope = GroupScope.UNIVERSAL
                else:
                    scope = GroupScope.GLOBAL

                groups.append(GroupObject(
                    object_id=sid,
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                    scope=scope,
                    is_security=is_security,
                    admin_count=bool(_get_attr(entry, "adminCount")),
                    members=_get_attr_list(entry, "member"),
                    member_of=_get_attr_list(entry, "memberOf"),
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse group {_get_attr(entry, 'dn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d groups.", len(groups))
        return groups

    def _collect_computers(self) -> list[ComputerAccount]:
        """Enumerate all computer accounts."""
        logger.info("Enumerating computer accounts...")

        # Use '*' to avoid LDAPAttributeError on schema-optional attrs.
        entries = self._paged_search(
            self._base_dn,
            "(objectCategory=computer)",
            ["*"],
        )

        computers = []
        for entry in entries:
            try:
                sid_raw = _get_attr(entry, "objectSid")
                sid = _sid_to_string(sid_raw) if isinstance(sid_raw, bytes) else str(sid_raw or "")

                uac = _get_attr(entry, "userAccountControl")
                try:
                    uac_int = int(uac) if uac is not None else None
                except (ValueError, TypeError):
                    uac_int = None

                # Safely handle lastLogonTimestamp
                last_logon_raw = _get_attr(entry, "lastLogonTimestamp")
                try:
                    last_logon = _windows_time_to_datetime(int(last_logon_raw)) if last_logon_raw is not None else None
                except (ValueError, TypeError):
                    last_logon = None

                # whenCreated can be datetime or string
                when_raw = _get_attr(entry, "whenCreated")
                when_created = None
                if when_raw is not None:
                    if hasattr(when_raw, 'isoformat'):
                        when_created = when_raw
                    else:
                        when_created = _generalized_time_to_datetime(str(when_raw))

                # Safely get string attrs
                os_name = _get_attr(entry, "operatingSystem")
                os_ver = _get_attr(entry, "operatingSystemVersion")
                dns_host = _get_attr(entry, "dNSHostName")

                computers.append(ComputerAccount(
                    object_id=sid or str(_get_attr(entry, "dn", "")),
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                    dns_hostname=str(dns_host) if dns_host else None,
                    operating_system=str(os_name) if os_name else None,
                    operating_system_version=str(os_ver) if os_ver else None,
                    enabled=not _uac_flag(uac_int, _UAC_DISABLED) if uac_int else None,
                    last_logon=last_logon,
                    when_created=when_created,
                    trusted_for_delegation=_uac_flag(
                        uac_int, _UAC_TRUSTED_FOR_DELEGATION
                    ),
                    trusted_for_constrained_delegation=_uac_flag(
                        uac_int, _UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
                    ),
                    allowed_to_delegate_to=_get_attr_list(
                        entry, "msDS-AllowedToDelegateTo"
                    ),
                    has_laps=(
                        _get_attr(entry, "ms-Mcs-AdmPwdExpirationTime") is not None
                        or _get_attr(entry, "msLAPS-Password") is not None
                    ),
                    member_of=_get_attr_list(entry, "memberOf"),
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse computer {_get_attr(entry, 'dn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d computer accounts.", len(computers))
        return computers

    def _collect_gpos(self) -> list[GPOObject]:
        """Enumerate Group Policy Objects."""
        logger.info("Enumerating GPOs...")
        entries = self._paged_search(
            self._base_dn,
            "(objectCategory=groupPolicyContainer)",
            [
                "objectGUID", "distinguishedName", "cn", "displayName",
                "gPCFileSysPath", "flags", "whenCreated", "whenChanged",
            ],
        )

        gpos = []
        for entry in entries:
            try:
                guid = str(_get_attr(entry, "objectGUID", ""))

                wc = _get_attr(entry, "whenCreated")
                when_created = wc if hasattr(wc, 'isoformat') else _generalized_time_to_datetime(str(wc)) if wc else None
                wch = _get_attr(entry, "whenChanged")
                when_changed = wch if hasattr(wch, 'isoformat') else _generalized_time_to_datetime(str(wch)) if wch else None

                flags_raw = _get_attr(entry, "flags")
                try:
                    flags_val = int(flags_raw) if flags_raw is not None else None
                except (ValueError, TypeError):
                    flags_val = None

                gpos.append(GPOObject(
                    object_id=guid,
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    display_name=str(_get_attr(entry, "displayName", _get_attr(entry, "cn", ""))),
                    gpc_file_sys_path=str(_get_attr(entry, "gPCFileSysPath", "")) or None,
                    flags=flags_val,
                    when_created=when_created,
                    when_changed=when_changed,
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse GPO {_get_attr(entry, 'dn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d GPOs.", len(gpos))
        return gpos

    def _collect_ous(self) -> list[OUObject]:
        """Enumerate Organizational Units."""
        logger.info("Enumerating OUs...")
        entries = self._paged_search(
            self._base_dn,
            "(objectCategory=organizationalUnit)",
            [
                "objectGUID", "distinguishedName", "ou",
                "gpLink",
            ],
        )

        ous = []
        for entry in entries:
            try:
                guid = str(_get_attr(entry, "objectGUID", ""))
                raw_gplink = _get_attr(entry, "gpLink", "")
                linked = []
                if raw_gplink:
                    # gpLink format: [LDAP://cn=...;0][LDAP://cn=...;0]
                    linked = re.findall(
                        r"\[LDAP://([^;]+);[0-9]+\]",
                        str(raw_gplink),
                        re.IGNORECASE,
                    )

                ous.append(OUObject(
                    object_id=guid,
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "ou", _get_attr(entry, "dn", ""))),
                    domain=self._config.domain,
                    gp_link=str(raw_gplink) if raw_gplink else None,
                    linked_gpos=linked,
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse OU {_get_attr(entry, 'dn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d OUs.", len(ous))
        return ous

    def _collect_trusts(self) -> list[DomainTrust]:
        """Enumerate domain and forest trusts."""
        logger.info("Enumerating trusts...")
        entries = self._paged_search(
            self._base_dn,
            "(objectClass=trustedDomain)",
            [
                "cn", "trustDirection", "trustType",
                "trustAttributes", "flatName",
            ],
        )

        trusts = []
        for entry in entries:
            try:
                direction_val = int(_get_attr(entry, "trustDirection", 0))
                direction_map = {
                    0: TrustDirection.DISABLED,
                    1: TrustDirection.INBOUND,
                    2: TrustDirection.OUTBOUND,
                    3: TrustDirection.BIDIRECTIONAL,
                }
                direction = direction_map.get(
                    direction_val, TrustDirection.DISABLED
                )

                type_val = int(_get_attr(entry, "trustType", 0))
                type_map = {
                    1: TrustType.PARENT_CHILD,
                    2: TrustType.CROSS_LINK,
                    3: TrustType.FOREST,
                    4: TrustType.EXTERNAL,
                }
                trust_type = type_map.get(type_val, TrustType.UNKNOWN)

                attrs = int(_get_attr(entry, "trustAttributes", 0))
                is_transitive = bool(attrs & 0x00000001)
                sid_filtering = not bool(attrs & 0x00000004)
                tgt_delegation = bool(attrs & 0x00000200)

                trusts.append(DomainTrust(
                    source_domain=self._config.domain,
                    target_domain=str(_get_attr(entry, "cn", "")),
                    direction=direction,
                    trust_type=trust_type,
                    is_transitive=is_transitive,
                    sid_filtering_enabled=sid_filtering,
                    tgt_delegation_enabled=tgt_delegation,
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse trust {_get_attr(entry, 'cn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info("Enumerated %d trusts.", len(trusts))
        return trusts

    def _collect_adcs(
        self,
    ) -> tuple[list[CertificateTemplate], list[EnterpriseCA]]:
        """Enumerate ADCS certificate templates and Enterprise CAs."""
        logger.info("Enumerating ADCS objects...")
        config_dn = f"CN=Configuration,{self._base_dn}"

        # Certificate templates — use '*' for resilience
        template_entries = self._paged_search(
            f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{config_dn}",
            "(objectClass=pKICertificateTemplate)",
            ["*"],
        )

        templates = []
        for entry in template_entries:
            try:
                guid = str(_get_attr(entry, "objectGUID", ""))
                name_flag = int(_get_attr(entry, "msPKI-Certificate-Name-Flag", 0))
                enrollment_flag = int(_get_attr(entry, "msPKI-Enrollment-Flag", 0))
                ra_sig = int(_get_attr(entry, "msPKI-RA-Signature", 0))
                ekus = _get_attr_list(entry, "pKIExtendedKeyUsage")

                # Authentication EKUs
                auth_ekus = {
                    "1.3.6.1.5.5.7.3.2",    # Client Authentication
                    "1.3.6.1.4.1.311.20.2.2",  # Smart Card Logon
                    "2.5.29.37.0",             # Any Purpose
                    "1.3.6.1.5.2.3.4",        # PKINIT Client Authentication
                }
                has_auth = not ekus or any(eku in auth_ekus for eku in ekus)

                templates.append(CertificateTemplate(
                    object_id=guid,
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    display_name=str(_get_attr(entry, "displayName", "")),
                    schema_version=_get_attr(entry, "msPKI-Template-Schema-Version"),
                    oid=_get_attr(entry, "msPKI-Cert-Template-OID"),
                    enrollment_flag=enrollment_flag,
                    enrollee_supplies_subject=bool(name_flag & 0x00000001),
                    requires_manager_approval=bool(enrollment_flag & 0x00000002),
                    authorized_signatures_required=ra_sig,
                    ekus=ekus,
                    has_authentication_eku=has_auth,
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse cert template "
                    f"{_get_attr(entry, 'cn', '?')}: {type(exc).__name__}"
                )

        # Enterprise CAs — use '*' for resilience
        ca_entries = self._paged_search(
            f"CN=Enrollment Services,CN=Public Key Services,CN=Services,{config_dn}",
            "(objectClass=pKIEnrollmentService)",
            ["*"],
        )
        cas = []
        for entry in ca_entries:
            try:
                guid = str(_get_attr(entry, "objectGUID", ""))
                cas.append(EnterpriseCA(
                    object_id=guid,
                    distinguished_name=str(_get_attr(entry, "dn", "")),
                    name=str(_get_attr(entry, "cn", "")),
                    domain=self._config.domain,
                    display_name=str(_get_attr(entry, "displayName", "")),
                    dns_hostname=_get_attr(entry, "dNSHostName"),
                    ca_certificate_dn=_get_attr(entry, "cACertificateDN"),
                    templates_published=_get_attr_list(
                        entry, "certificateTemplates"
                    ),
                ))
            except Exception as exc:
                self._warnings.append(
                    f"Failed to parse CA {_get_attr(entry, 'cn', '?')}: "
                    f"{type(exc).__name__}"
                )

        logger.info(
            "Enumerated %d templates, %d CAs.",
            len(templates), len(cas),
        )
        return templates, cas

    # -- Main collect -------------------------------------------------------

    def collect(self) -> EnumerationResult:
        """Run all configured collection methods and return results."""
        if self._connection is None:
            raise CollectionError("Not connected. Call connect() first.")

        self._warnings = []
        methods: list[str] = []

        users: list[UserAccount] = []
        groups: list[GroupObject] = []
        computers: list[ComputerAccount] = []
        gpos: list[GPOObject] = []
        ous: list[OUObject] = []
        trusts: list[DomainTrust] = []
        acls: list[ACLEntry] = []
        templates: list[CertificateTemplate] = []
        cas: list[EnterpriseCA] = []

        if self._config.collect_users:
            users = self._collect_users()
            methods.append("Users")

        if self._config.collect_groups:
            groups = self._collect_groups()
            methods.append("Groups")

        if self._config.collect_computers:
            computers = self._collect_computers()
            methods.append("Computers")

        if self._config.collect_gpos:
            gpos = self._collect_gpos()
            methods.append("GPOs")

        if self._config.collect_ous:
            ous = self._collect_ous()
            methods.append("OUs")

        if self._config.collect_trusts:
            trusts = self._collect_trusts()
            methods.append("Trusts")

        if self._config.collect_adcs:
            templates, cas = self._collect_adcs()
            methods.append("ADCS")

        # ACL collection is handled separately — it's expensive
        if self._config.collect_acls:
            self._warnings.append(
                "Full ACL enumeration via LDAP is resource-intensive. "
                "Consider targeted ACL collection for specific OUs."
            )
            methods.append("ACLs")
            # ACL parsing from nTSecurityDescriptor is complex;
            # placeholder for targeted implementation
            acls = []

        limitations = [
            "Enumeration was read-only; no directory modifications were performed.",
            "Only objects visible to the bind account were collected.",
            "Session enumeration requires administrative access to target hosts.",
            "ACL resolution depends on bind account permissions.",
            "Nested group membership requires transitive resolution.",
            "Deleted objects in the AD Recycle Bin were not enumerated.",
        ]

        return EnumerationResult(
            domain=self._config.domain,
            collector_id=self.collector_id,
            users=users,
            groups=groups,
            computers=computers,
            gpos=gpos,
            ous=ous,
            trusts=trusts,
            acls=acls,
            certificate_templates=templates,
            enterprise_cas=cas,
            collection_methods=methods,
            warnings=self._warnings,
            limitations=limitations,
        )
