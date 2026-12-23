from pydantic import BaseModel, ConfigDict, Field


class PasswordPolicyBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    minimum_password_length: int = Field(
        default=14, ge=1
    )

    password_history_count: int = Field(
        default=24, ge=0
    )

    complexity_enabled: bool = True

    reversible_encryption_enabled: bool = False


class AccountLockoutBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    maximum_lockout_threshold: int = Field(
        default=10, ge=1, le=999
    )

    minimum_lockout_duration: int = Field(
        default=15, ge=1
    )

    minimum_reset_counter: int = Field(
        default=15, ge=1
    )


class PasswordAgeBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    minimum_password_age_days: int = Field(
        default=1, ge=0
    )

    maximum_password_age_days: int | None = Field(
        default=None, ge=1
    )


class AccountGovernanceBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    ownership_documented: bool = True
    access_reviews_performed: bool = True
    inactive_accounts_reviewed: bool = True
    deprovisioning_verified: bool = True
    expiration_policy_documented: bool = True
    password_exceptions_reviewed: bool = True
    shared_accounts_governed: bool = True
    provisioning_approved: bool = True


class PrivilegedAccessBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    privileged_access_authorized: bool = True
    privileged_access_reviewed: bool = True
    administrative_accounts_separated: bool = True
    least_privilege_reviewed: bool = True
    emergency_access_governed: bool = True
    privileged_sessions_monitored: bool = True
    privileged_access_revoked: bool = True


class ServiceAccountBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    service_account_ownership_documented: bool = True
    managed_service_accounts_adopted: bool = True
    credential_rotation_verified: bool = True
    service_account_least_privilege_reviewed: bool = True
    service_account_lifecycle_reviewed: bool = True


class AuthenticationBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    ldap_signing_enforced: bool = True
    ldap_channel_binding_enforced: bool = True
    ntlm_restriction_policy_enabled: bool = True
    kerberos_modern_encryption_required: bool = True
    smb_signing_required: bool = True
    smbv1_enabled: bool = False


class DomainControllerBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    security_patch_compliant: bool = True
    endpoint_protection_enforced: bool = True
    host_firewall_enforced: bool = True
    administrative_access_restricted: bool = True
    backup_recovery_verified: bool = True


class GroupPolicyBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    gpo_changes_authorized: bool = True
    gpo_permissions_reviewed: bool = True
    gpo_security_baseline_verified: bool = True
    gpo_backups_verified: bool = True
    gpo_lifecycle_reviewed: bool = True

    gpo_ownership_documented: bool = True
    gpo_delegation_governed: bool = True
    gpo_content_integrity_verified: bool = True
    gpo_link_authorization_reviewed: bool = True
    gpo_change_monitoring_verified: bool = True
    gpo_security_filtering_reviewed: bool = True
    gpo_exceptions_governed: bool = True
    gpo_deployment_validated: bool = True
    gpo_configuration_consistency_verified: bool = True
    gpo_recovery_tested: bool = True


class AuditLoggingBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True
    )

    advanced_audit_policy_enforced: bool = True
    centralized_log_collection_enabled: bool = True
    minimum_security_log_retention_days: int = Field(
        default=90, ge=1
    )
    security_monitoring_reviewed: bool = True


class CertificateServicesBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    ca_inventory_documented: bool = True
    certificate_templates_reviewed: bool = True
    enrollment_authorization_reviewed: bool = True
    certificate_issuance_policy_reviewed: bool = True
    ca_administrative_access_reviewed: bool = True
    certificate_authentication_policy_reviewed: bool = True
    certificate_mapping_policy_reviewed: bool = True
    enrollment_transport_security_verified: bool = True
    ca_private_key_protection_verified: bool = True
    cryptographic_baseline_verified: bool = True
    certificate_validity_policy_reviewed: bool = True
    certificate_revocation_verified: bool = True
    ca_audit_logging_verified: bool = True
    ca_backup_recovery_verified: bool = True
    certificate_lifecycle_reviewed: bool = True


class AccessControlBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    object_ownership_documented: bool = True
    permission_baseline_documented: bool = True
    permission_changes_authorized: bool = True
    permission_inheritance_reviewed: bool = True
    sensitive_object_access_reviewed: bool = True
    ou_permissions_reviewed: bool = True
    administrative_permissions_separated: bool = True
    excessive_permissions_remediated: bool = True
    permission_exceptions_governed: bool = True
    permission_changes_monitored: bool = True
    permission_revocation_verified: bool = True
    permission_baseline_revalidated: bool = True


class DNSGovernanceBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    dns_asset_inventory_maintained: bool = True
    zone_lifecycle_governed: bool = True
    dns_change_approval_verified: bool = True
    dns_service_resilience_reviewed: bool = True
    dns_update_policy_reviewed: bool = True
    dns_forwarding_policy_reviewed: bool = True
    dns_logging_reviewed: bool = True
    dns_configuration_backups_verified: bool = True
    dns_retirement_verified: bool = True


class FederationGovernanceBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    federation_inventory_maintained: bool = True
    federation_ownership_documented: bool = True
    federation_agreements_reviewed: bool = True
    federation_claims_governed: bool = True
    federation_signing_key_lifecycle_reviewed: bool = True
    federation_expiry_monitoring_verified: bool = True
    federation_access_termination_verified: bool = True
    federation_change_testing_verified: bool = True
    federation_outage_procedures_tested: bool = True


class DirectoryRecoveryBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    recovery_objectives_approved: bool = True
    recovery_plan_documented: bool = True
    recovery_backups_isolated: bool = True
    recovery_backup_integrity_verified: bool = True
    recovery_exercises_documented: bool = True
    recovery_dependencies_documented: bool = True
    recovery_contact_roster_reviewed: bool = True
    recovery_evidence_retained: bool = True
    recovery_findings_closed: bool = True


class EndpointGovernanceBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    endpoint_enrollment_authorized: bool = True
    endpoint_inventory_reconciled: bool = True
    endpoint_ownership_recorded: bool = True
    endpoint_baseline_compliance_reviewed: bool = True
    endpoint_patch_exceptions_approved: bool = True
    endpoint_protection_health_reviewed: bool = True
    endpoint_disk_protection_reviewed: bool = True
    endpoint_retirement_verified: bool = True
    endpoint_support_lifecycle_reviewed: bool = True


class ChangeAssuranceBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    directory_change_register_maintained: bool = True
    directory_change_risk_reviewed: bool = True
    directory_change_peer_reviewed: bool = True
    directory_change_test_evidence_retained: bool = True
    directory_change_rollback_approved: bool = True
    directory_change_post_validation_verified: bool = True
    directory_emergency_changes_reviewed: bool = True
    directory_change_drift_reviewed: bool = True
    directory_change_closure_verified: bool = True


class IncidentReadinessBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    identity_incident_plan_approved: bool = True
    identity_incident_roles_assigned: bool = True
    identity_incident_triage_reviewed: bool = True
    identity_incident_evidence_handling_reviewed: bool = True
    identity_incident_communications_tested: bool = True
    identity_incident_containment_approved: bool = True
    identity_incident_recovery_handoff_tested: bool = True
    identity_incident_exercises_completed: bool = True
    identity_incident_lessons_tracked: bool = True


class EvidenceGovernanceBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    evidence_collection_scope_approved: bool = True
    evidence_owner_approval_recorded: bool = True
    evidence_provenance_documented: bool = True
    evidence_currency_reviewed: bool = True
    evidence_access_restricted: bool = True
    evidence_sensitive_data_minimized: bool = True
    evidence_retention_approved: bool = True
    evidence_disposal_verified: bool = True
    evidence_exceptions_approved: bool = True


class SecurityBaseline(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    password_policy: PasswordPolicyBaseline = Field(
        default_factory=PasswordPolicyBaseline
    )

    account_lockout_policy: AccountLockoutBaseline = Field(
        default_factory=AccountLockoutBaseline
    )


    password_age_policy: PasswordAgeBaseline = Field(
        default_factory=PasswordAgeBaseline
    )

    account_governance: AccountGovernanceBaseline = Field(
        default_factory=AccountGovernanceBaseline
    )

    privileged_access: PrivilegedAccessBaseline = Field(
        default_factory=PrivilegedAccessBaseline
    )

    service_accounts: ServiceAccountBaseline = Field(
        default_factory=ServiceAccountBaseline
    )

    authentication: AuthenticationBaseline = Field(
        default_factory=AuthenticationBaseline
    )

    domain_controller: DomainControllerBaseline = Field(
        default_factory=DomainControllerBaseline
    )

    group_policy: GroupPolicyBaseline = Field(
        default_factory=GroupPolicyBaseline
    )

    audit_logging: AuditLoggingBaseline = Field(
        default_factory=AuditLoggingBaseline
    )

    certificate_services: CertificateServicesBaseline = Field(
        default_factory=CertificateServicesBaseline
    )

    access_control: AccessControlBaseline = Field(
        default_factory=AccessControlBaseline
    )

    dns_governance: DNSGovernanceBaseline = Field(default_factory=DNSGovernanceBaseline)
    federation_governance: FederationGovernanceBaseline = Field(default_factory=FederationGovernanceBaseline)
    directory_recovery: DirectoryRecoveryBaseline = Field(default_factory=DirectoryRecoveryBaseline)
    endpoint_governance: EndpointGovernanceBaseline = Field(default_factory=EndpointGovernanceBaseline)
    change_assurance: ChangeAssuranceBaseline = Field(default_factory=ChangeAssuranceBaseline)
    incident_readiness: IncidentReadinessBaseline = Field(default_factory=IncidentReadinessBaseline)
    evidence_governance: EvidenceGovernanceBaseline = Field(default_factory=EvidenceGovernanceBaseline)
