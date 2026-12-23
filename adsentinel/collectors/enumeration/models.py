"""Pydantic models for enumerated Active Directory objects.

These models represent the defensive equivalent of BloodHound's
collected data: users, groups, computers, GPOs, OUs, trusts,
ACL entries, ADCS templates, and session data.

All models use strict validation and forbid extra fields to
maintain evidence integrity.
"""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class ObjectType(StrEnum):
    USER = "User"
    GROUP = "Group"
    COMPUTER = "Computer"
    GPO = "GroupPolicyObject"
    OU = "OrganizationalUnit"
    DOMAIN = "Domain"
    TRUST = "Trust"
    CERTIFICATE_TEMPLATE = "CertificateTemplate"
    ENTERPRISE_CA = "EnterpriseCA"


class TrustDirection(StrEnum):
    INBOUND = "Inbound"
    OUTBOUND = "Outbound"
    BIDIRECTIONAL = "Bidirectional"
    DISABLED = "Disabled"


class TrustType(StrEnum):
    PARENT_CHILD = "ParentChild"
    CROSS_LINK = "CrossLink"
    FOREST = "Forest"
    EXTERNAL = "External"
    UNKNOWN = "Unknown"


class GroupScope(StrEnum):
    DOMAIN_LOCAL = "DomainLocal"
    GLOBAL = "Global"
    UNIVERSAL = "Universal"


class ACERightType(StrEnum):
    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    WRITE_DACL = "WriteDacl"
    WRITE_OWNER = "WriteOwner"
    EXTENDED_RIGHT = "ExtendedRight"
    ADD_MEMBER = "AddMember"
    FORCE_CHANGE_PASSWORD = "ForceChangePassword"
    ADD_KEY_CREDENTIAL_LINK = "AddKeyCredentialLink"
    READ_LAPS_PASSWORD = "ReadLAPSPassword"
    READ_GMSA_PASSWORD = "ReadGMSAPassword"
    WRITE_SPN = "WriteSPN"
    ADD_SELF = "AddSelf"
    OWNS = "Owns"
    ALL_EXTENDED_RIGHTS = "AllExtendedRights"
    DS_REPLICATION_GET_CHANGES = "DS-Replication-Get-Changes"
    DS_REPLICATION_GET_CHANGES_ALL = "DS-Replication-Get-Changes-All"
    OTHER = "Other"


class EnrollmentFlag(StrEnum):
    ENROLLEE_SUPPLIES_SUBJECT = "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"
    PEND_ALL_REQUESTS = "CT_FLAG_PEND_ALL_REQUESTS"
    PUBLISH_TO_DS = "CT_FLAG_PUBLISH_TO_DS"
    AUTO_ENROLLMENT = "CT_FLAG_AUTO_ENROLLMENT"


# ---------------------------------------------------------------------------
# Base AD object
# ---------------------------------------------------------------------------

class ADObject(BaseModel):
    """Base model for all enumerated AD objects."""

    model_config = ConfigDict(extra="forbid", strict=False)

    object_id: str = Field(
        description="objectSid or objectGUID as a string."
    )
    distinguished_name: str = Field(
        min_length=1, max_length=4096,
        description="Full DN of the object."
    )
    name: str = Field(min_length=1, max_length=256)
    object_type: ObjectType
    domain: str = Field(min_length=1, max_length=253)


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------

class UserAccount(ADObject):
    """An enumerated user account with security-relevant properties."""

    object_type: ObjectType = ObjectType.USER

    sam_account_name: str = Field(min_length=1, max_length=256)
    user_principal_name: str | None = None
    enabled: bool | None = None
    admin_count: bool = False
    is_sensitive: bool = False
    password_never_expires: bool = False
    password_not_required: bool = False
    password_last_set: datetime | None = None
    last_logon: datetime | None = None
    logon_count: int | None = None
    when_created: datetime | None = None

    # Kerberos delegation
    trusted_for_delegation: bool = False
    trusted_for_constrained_delegation: bool = False
    allowed_to_delegate_to: list[str] = Field(default_factory=list)

    # Kerberoasting / AS-REP roasting
    has_spn: bool = False
    service_principal_names: list[str] = Field(default_factory=list)
    does_not_require_preauth: bool = False

    # Group membership (DNs of direct groups)
    member_of: list[str] = Field(default_factory=list)

    # Description (can contain plaintext passwords)
    description: str | None = None

    # LAPS
    has_laps: bool = False

    # Managed service account
    is_gmsa: bool = False


# ---------------------------------------------------------------------------
# Group
# ---------------------------------------------------------------------------

class GroupObject(ADObject):
    """An enumerated AD group."""

    object_type: ObjectType = ObjectType.GROUP

    sam_account_name: str = Field(min_length=1, max_length=256)
    scope: GroupScope = GroupScope.GLOBAL
    is_security: bool = True
    admin_count: bool = False
    members: list[str] = Field(
        default_factory=list,
        description="DNs of direct members."
    )
    member_of: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Computer
# ---------------------------------------------------------------------------

class ComputerAccount(ADObject):
    """An enumerated computer account."""

    object_type: ObjectType = ObjectType.COMPUTER

    sam_account_name: str = Field(min_length=1, max_length=256)
    dns_hostname: str | None = None
    operating_system: str | None = None
    operating_system_version: str | None = None
    enabled: bool | None = None
    last_logon: datetime | None = None
    when_created: datetime | None = None

    # Delegation
    trusted_for_delegation: bool = False
    trusted_for_constrained_delegation: bool = False
    allowed_to_delegate_to: list[str] = Field(default_factory=list)

    # LAPS
    has_laps: bool = False

    member_of: list[str] = Field(default_factory=list)

    # Local admin information (collected via SMB, optional)
    local_admins: list[str] = Field(default_factory=list)
    rdp_users: list[str] = Field(default_factory=list)
    dcom_users: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# GPO
# ---------------------------------------------------------------------------

class GPOObject(ADObject):
    """An enumerated Group Policy Object."""

    object_type: ObjectType = ObjectType.GPO

    display_name: str = Field(min_length=1, max_length=256)
    gpc_file_sys_path: str | None = None
    flags: int | None = None
    when_created: datetime | None = None
    when_changed: datetime | None = None

    # OUs this GPO is linked to
    linked_ous: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Organizational Unit
# ---------------------------------------------------------------------------

class OUObject(ADObject):
    """An enumerated Organizational Unit."""

    object_type: ObjectType = ObjectType.OU

    gp_link: str | None = Field(
        default=None,
        description="Raw gpLink attribute value."
    )
    linked_gpos: list[str] = Field(
        default_factory=list,
        description="Parsed GPO DNs linked to this OU."
    )
    child_objects: int = 0


# ---------------------------------------------------------------------------
# Trust
# ---------------------------------------------------------------------------

class DomainTrust(BaseModel):
    """An enumerated domain or forest trust."""

    model_config = ConfigDict(extra="forbid", strict=False)

    source_domain: str = Field(min_length=1, max_length=253)
    target_domain: str = Field(min_length=1, max_length=253)
    direction: TrustDirection
    trust_type: TrustType = TrustType.UNKNOWN
    is_transitive: bool = False
    sid_filtering_enabled: bool = True
    tgt_delegation_enabled: bool = False
    selective_authentication: bool = False
    rc4_encryption_only: bool = False


# ---------------------------------------------------------------------------
# ACL Entry
# ---------------------------------------------------------------------------

class ACLEntry(BaseModel):
    """A single access control entry on an AD object."""

    model_config = ConfigDict(extra="forbid", strict=False)

    source_sid: str = Field(
        description="SID of the principal that holds the right."
    )
    source_name: str | None = None
    source_type: ObjectType | None = None
    target_dn: str = Field(
        description="DN of the object the ACE applies to."
    )
    target_type: ObjectType | None = None
    right_type: ACERightType
    is_inherited: bool = False
    object_ace_type: str | None = Field(
        default=None,
        description="GUID of the extended right or property set, if applicable."
    )


# ---------------------------------------------------------------------------
# ADCS Certificate Template
# ---------------------------------------------------------------------------

class CertificateTemplate(ADObject):
    """An enumerated ADCS certificate template (for ESC detection)."""

    object_type: ObjectType = ObjectType.CERTIFICATE_TEMPLATE

    display_name: str = Field(min_length=1, max_length=256)
    schema_version: int | None = None
    oid: str | None = None

    enrollment_flag: int | None = None
    enrollee_supplies_subject: bool = False
    requires_manager_approval: bool = False
    authorized_signatures_required: int = 0

    # Who can enroll
    enrollment_permissions: list[str] = Field(
        default_factory=list,
        description="SIDs/names allowed to enroll."
    )

    # EKUs
    ekus: list[str] = Field(default_factory=list)
    has_authentication_eku: bool = False
    has_any_purpose_eku: bool = False
    has_no_eku: bool = False
    has_enrollment_agent_eku: bool = False

    # Crypto
    minimum_key_size: int | None = None
    signature_algorithm: str | None = None

    # Validity
    validity_period: str | None = None
    renewal_period: str | None = None
    validity_days: int | None = None

    # Owner
    owner_sid: str | None = None

    # Permissions (for ESC4)
    writeable_by_low_priv: bool = False


class EnterpriseCA(ADObject):
    """An enumerated Enterprise CA."""

    object_type: ObjectType = ObjectType.ENTERPRISE_CA

    display_name: str = Field(min_length=1, max_length=256)
    dns_hostname: str | None = None
    ca_certificate_dn: str | None = None
    templates_published: list[str] = Field(default_factory=list)
    enrollment_endpoints: list[str] = Field(default_factory=list)

    # ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 flag
    san_flag_enabled: bool = False

    # ESC7: Dangerous CA permissions
    manage_ca_principals: list[str] = Field(default_factory=list)
    manage_certificates_principals: list[str] = Field(default_factory=list)

    # ESC8: HTTP enrollment endpoints
    has_http_enrollment: bool = False

    # Audit
    audit_filter_enabled: bool = False


# ---------------------------------------------------------------------------
# Session (from SMB or NetSessionEnum — optional, requires privileges)
# ---------------------------------------------------------------------------

class SessionRecord(BaseModel):
    """An observed user session on a computer."""

    model_config = ConfigDict(extra="forbid", strict=False)

    user_sid: str
    user_name: str | None = None
    computer_dn: str
    computer_name: str | None = None
    observed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )


# ---------------------------------------------------------------------------
# Enumeration Result (top-level collection output)
# ---------------------------------------------------------------------------

class EnumerationResult(BaseModel):
    """Complete enumeration snapshot of an AD domain."""

    model_config = ConfigDict(extra="forbid", strict=False)

    enumeration_id: str = Field(
        default_factory=lambda: str(uuid4())
    )
    domain: str = Field(min_length=1, max_length=253)
    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
    collector_id: str = "ADS-COL-ENUM-LDAP"

    # Enumerated objects
    users: list[UserAccount] = Field(default_factory=list)
    groups: list[GroupObject] = Field(default_factory=list)
    computers: list[ComputerAccount] = Field(default_factory=list)
    gpos: list[GPOObject] = Field(default_factory=list)
    ous: list[OUObject] = Field(default_factory=list)
    trusts: list[DomainTrust] = Field(default_factory=list)
    acls: list[ACLEntry] = Field(default_factory=list)
    certificate_templates: list[CertificateTemplate] = Field(
        default_factory=list
    )
    enterprise_cas: list[EnterpriseCA] = Field(default_factory=list)
    sessions: list[SessionRecord] = Field(default_factory=list)

    # Collection metadata
    collection_methods: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

    @property
    def total_objects(self) -> int:
        return (
            len(self.users) + len(self.groups)
            + len(self.computers) + len(self.gpos)
            + len(self.ous) + len(self.trusts)
            + len(self.acls) + len(self.certificate_templates)
            + len(self.enterprise_cas) + len(self.sessions)
        )

    def summary(self) -> dict:
        return {
            "domain": self.domain,
            "collected_at": self.collected_at.isoformat(),
            "users": len(self.users),
            "groups": len(self.groups),
            "computers": len(self.computers),
            "gpos": len(self.gpos),
            "ous": len(self.ous),
            "trusts": len(self.trusts),
            "acl_entries": len(self.acls),
            "certificate_templates": len(self.certificate_templates),
            "enterprise_cas": len(self.enterprise_cas),
            "sessions": len(self.sessions),
            "total_objects": self.total_objects,
            "collection_methods": self.collection_methods,
            "warnings": self.warnings,
        }
