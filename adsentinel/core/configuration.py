from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class PasswordPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    minimum_password_length: int | None = Field(
        default=None, ge=0
    )
    password_history_count: int | None = Field(
        default=None, ge=0
    )
    complexity_enabled: bool | None = None
    reversible_encryption_enabled: bool | None = None


class AccountLockoutPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    lockout_threshold: int | None = Field(
        default=None, ge=0, le=999
    )
    lockout_duration_minutes: int | None = Field(
        default=None, ge=0
    )
    reset_counter_minutes: int | None = Field(
        default=None, ge=0
    )


class PasswordAgePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    minimum_password_age_days: int | None = Field(
        default=None, ge=0
    )

    maximum_password_age_days: int | None = Field(
        default=None, ge=0
    )


class AccountGovernancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    ownership_documented: bool | None = None
    access_reviews_performed: bool | None = None
    inactive_accounts_reviewed: bool | None = None
    deprovisioning_verified: bool | None = None
    expiration_policy_documented: bool | None = None
    password_exceptions_reviewed: bool | None = None
    shared_accounts_governed: bool | None = None
    provisioning_approved: bool | None = None
    evidence_references: dict[str, str] = Field(default_factory=dict)


class PrivilegedAccessPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    privileged_access_authorized: bool | None = None
    privileged_access_reviewed: bool | None = None
    administrative_accounts_separated: bool | None = None
    least_privilege_reviewed: bool | None = None
    emergency_access_governed: bool | None = None
    privileged_sessions_monitored: bool | None = None
    privileged_access_revoked: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class ServiceAccountPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    service_account_ownership_documented: bool | None = None
    managed_service_accounts_adopted: bool | None = None
    credential_rotation_verified: bool | None = None
    service_account_least_privilege_reviewed: bool | None = None
    service_account_lifecycle_reviewed: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class AuthenticationPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    ldap_signing_enforced: bool | None = None
    ldap_channel_binding_enforced: bool | None = None
    ntlm_restriction_policy_enabled: bool | None = None
    kerberos_modern_encryption_required: bool | None = None
    smb_signing_required: bool | None = None
    smbv1_enabled: bool | None = None


class DomainControllerPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    security_patch_compliant: bool | None = None
    endpoint_protection_enforced: bool | None = None
    host_firewall_enforced: bool | None = None
    administrative_access_restricted: bool | None = None
    backup_recovery_verified: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class GroupPolicyGovernance(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    gpo_changes_authorized: bool | None = None
    gpo_permissions_reviewed: bool | None = None
    gpo_security_baseline_verified: bool | None = None
    gpo_backups_verified: bool | None = None
    gpo_lifecycle_reviewed: bool | None = None

    gpo_ownership_documented: bool | None = None
    gpo_delegation_governed: bool | None = None
    gpo_content_integrity_verified: bool | None = None
    gpo_link_authorization_reviewed: bool | None = None
    gpo_change_monitoring_verified: bool | None = None
    gpo_security_filtering_reviewed: bool | None = None
    gpo_exceptions_governed: bool | None = None
    gpo_deployment_validated: bool | None = None
    gpo_configuration_consistency_verified: bool | None = None
    gpo_recovery_tested: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class AuditLoggingPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    advanced_audit_policy_enforced: bool | None = None
    centralized_log_collection_enabled: bool | None = None
    security_log_retention_days: int | None = Field(
        default=None, ge=0
    )
    security_monitoring_reviewed: bool | None = None
    evidence_references: dict[str, str] = Field(
        default_factory=dict
    )


class CertificateServicesPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    ca_inventory_documented: bool | None = None
    certificate_templates_reviewed: bool | None = None
    enrollment_authorization_reviewed: bool | None = None
    certificate_issuance_policy_reviewed: bool | None = None
    ca_administrative_access_reviewed: bool | None = None
    certificate_authentication_policy_reviewed: bool | None = None
    certificate_mapping_policy_reviewed: bool | None = None
    enrollment_transport_security_verified: bool | None = None
    ca_private_key_protection_verified: bool | None = None
    cryptographic_baseline_verified: bool | None = None
    certificate_validity_policy_reviewed: bool | None = None
    certificate_revocation_verified: bool | None = None
    ca_audit_logging_verified: bool | None = None
    ca_backup_recovery_verified: bool | None = None
    certificate_lifecycle_reviewed: bool | None = None

    evidence_references: dict[str, str] = Field(
        default_factory=dict
    )


class AccessControlPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    object_ownership_documented: bool | None = None
    permission_baseline_documented: bool | None = None
    permission_changes_authorized: bool | None = None
    permission_inheritance_reviewed: bool | None = None
    sensitive_object_access_reviewed: bool | None = None
    ou_permissions_reviewed: bool | None = None
    administrative_permissions_separated: bool | None = None
    excessive_permissions_remediated: bool | None = None
    permission_exceptions_governed: bool | None = None
    permission_changes_monitored: bool | None = None
    permission_revocation_verified: bool | None = None
    permission_baseline_revalidated: bool | None = None

    evidence_references: dict[str, str] = Field(
        default_factory=dict
    )


class DNSGovernancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    dns_asset_inventory_maintained: bool | None = None
    zone_lifecycle_governed: bool | None = None
    dns_change_approval_verified: bool | None = None
    dns_service_resilience_reviewed: bool | None = None
    dns_update_policy_reviewed: bool | None = None
    dns_forwarding_policy_reviewed: bool | None = None
    dns_logging_reviewed: bool | None = None
    dns_configuration_backups_verified: bool | None = None
    dns_retirement_verified: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class FederationGovernancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    federation_inventory_maintained: bool | None = None
    federation_ownership_documented: bool | None = None
    federation_agreements_reviewed: bool | None = None
    federation_claims_governed: bool | None = None
    federation_signing_key_lifecycle_reviewed: bool | None = None
    federation_expiry_monitoring_verified: bool | None = None
    federation_access_termination_verified: bool | None = None
    federation_change_testing_verified: bool | None = None
    federation_outage_procedures_tested: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class DirectoryRecoveryPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    recovery_objectives_approved: bool | None = None
    recovery_plan_documented: bool | None = None
    recovery_backups_isolated: bool | None = None
    recovery_backup_integrity_verified: bool | None = None
    recovery_exercises_documented: bool | None = None
    recovery_dependencies_documented: bool | None = None
    recovery_contact_roster_reviewed: bool | None = None
    recovery_evidence_retained: bool | None = None
    recovery_findings_closed: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class EndpointGovernancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    endpoint_enrollment_authorized: bool | None = None
    endpoint_inventory_reconciled: bool | None = None
    endpoint_ownership_recorded: bool | None = None
    endpoint_baseline_compliance_reviewed: bool | None = None
    endpoint_patch_exceptions_approved: bool | None = None
    endpoint_protection_health_reviewed: bool | None = None
    endpoint_disk_protection_reviewed: bool | None = None
    endpoint_retirement_verified: bool | None = None
    endpoint_support_lifecycle_reviewed: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class ChangeAssurancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    directory_change_register_maintained: bool | None = None
    directory_change_risk_reviewed: bool | None = None
    directory_change_peer_reviewed: bool | None = None
    directory_change_test_evidence_retained: bool | None = None
    directory_change_rollback_approved: bool | None = None
    directory_change_post_validation_verified: bool | None = None
    directory_emergency_changes_reviewed: bool | None = None
    directory_change_drift_reviewed: bool | None = None
    directory_change_closure_verified: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class IncidentReadinessPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    identity_incident_plan_approved: bool | None = None
    identity_incident_roles_assigned: bool | None = None
    identity_incident_triage_reviewed: bool | None = None
    identity_incident_evidence_handling_reviewed: bool | None = None
    identity_incident_communications_tested: bool | None = None
    identity_incident_containment_approved: bool | None = None
    identity_incident_recovery_handoff_tested: bool | None = None
    identity_incident_exercises_completed: bool | None = None
    identity_incident_lessons_tracked: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class EvidenceGovernancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_collection_scope_approved: bool | None = None
    evidence_owner_approval_recorded: bool | None = None
    evidence_provenance_documented: bool | None = None
    evidence_currency_reviewed: bool | None = None
    evidence_access_restricted: bool | None = None
    evidence_sensitive_data_minimized: bool | None = None
    evidence_retention_approved: bool | None = None
    evidence_disposal_verified: bool | None = None
    evidence_exceptions_approved: bool | None = None

    evidence_references: dict[str, str] = Field(default_factory=dict)


class DomainConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["1.0"] = "1.0"
    domain: str = Field(min_length=1, max_length=253)

    password_policy: PasswordPolicy | None = None
    account_governance: AccountGovernancePolicy | None = None
    password_age_policy: PasswordAgePolicy | None = None
    account_lockout_policy: AccountLockoutPolicy | None = None

    privileged_access: PrivilegedAccessPolicy | None = None

    service_accounts: ServiceAccountPolicy | None = None

    authentication: AuthenticationPolicy | None = None

    domain_controller: DomainControllerPolicy | None = None

    group_policy: GroupPolicyGovernance | None = None

    audit_logging: AuditLoggingPolicy | None = None

    certificate_services: CertificateServicesPolicy | None = None

    access_control: AccessControlPolicy | None = None

    dns_governance: DNSGovernancePolicy | None = None
    federation_governance: FederationGovernancePolicy | None = None
    directory_recovery: DirectoryRecoveryPolicy | None = None
    endpoint_governance: EndpointGovernancePolicy | None = None
    change_assurance: ChangeAssurancePolicy | None = None
    incident_readiness: IncidentReadinessPolicy | None = None
    evidence_governance: EvidenceGovernancePolicy | None = None

    def assessment_data(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)
