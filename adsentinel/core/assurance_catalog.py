"""Additional offline defensive assurance control definitions."""

from dataclasses import dataclass

from adsentinel.core.models import Severity


@dataclass(frozen=True, slots=True)
class AssuranceControl:
    identifier: str
    field: str
    title: str
    severity: Severity
    remediation: str


@dataclass(frozen=True, slots=True)
class AssuranceGroup:
    module_id: str
    section: str
    name: str
    controls: tuple[AssuranceControl, ...]


ASSURANCE_GROUPS = (
    AssuranceGroup(
        "ADS-DNS", "dns_governance", "DNS Security Governance", (
            AssuranceControl(
                "ADS-DNS-001",
                "dns_asset_inventory_maintained",
                "DNS service inventory",
                Severity.HIGH,
                "Maintain an inventory of directory-integrated DNS services and approved owners.",
            ),
            AssuranceControl(
                "ADS-DNS-002",
                "zone_lifecycle_governed",
                "DNS zone lifecycle",
                Severity.MEDIUM,
                "Require documented ownership, review and retirement of directory DNS zones.",
            ),
            AssuranceControl(
                "ADS-DNS-003",
                "dns_change_approval_verified",
                "DNS change approval",
                Severity.HIGH,
                "Require approved tickets for DNS record and zone changes.",
            ),
            AssuranceControl(
                "ADS-DNS-004",
                "dns_service_resilience_reviewed",
                "DNS service resilience",
                Severity.HIGH,
                "Review DNS service redundancy and availability test records.",
            ),
            AssuranceControl(
                "ADS-DNS-005",
                "dns_update_policy_reviewed",
                "DNS update policy governance",
                Severity.HIGH,
                "Review approved DNS update settings and document deviations.",
            ),
            AssuranceControl(
                "ADS-DNS-006",
                "dns_forwarding_policy_reviewed",
                "DNS forwarding policy",
                Severity.MEDIUM,
                "Maintain a reviewed policy for DNS forwarding and resolution services.",
            ),
            AssuranceControl(
                "ADS-DNS-007",
                "dns_logging_reviewed",
                "DNS logging and monitoring",
                Severity.MEDIUM,
                "Review DNS monitoring coverage, alert ownership and retention records.",
            ),
            AssuranceControl(
                "ADS-DNS-008",
                "dns_configuration_backups_verified",
                "DNS configuration backup",
                Severity.HIGH,
                "Verify that authorized DNS configuration backup records are current.",
            ),
            AssuranceControl(
                "ADS-DNS-009",
                "dns_retirement_verified",
                "DNS decommission verification",
                Severity.MEDIUM,
                "Verify retirement of DNS records and dependencies for decommissioned services.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-FED", "federation_governance", "Identity Federation Governance", (
            AssuranceControl(
                "ADS-FED-001",
                "federation_inventory_maintained",
                "Federation inventory",
                Severity.HIGH,
                "Maintain a register of authorized federation and identity-provider integrations.",
            ),
            AssuranceControl(
                "ADS-FED-002",
                "federation_ownership_documented",
                "Federation business ownership",
                Severity.MEDIUM,
                "Assign business and technical owners to federation integrations.",
            ),
            AssuranceControl(
                "ADS-FED-003",
                "federation_agreements_reviewed",
                "Federation trust agreements",
                Severity.HIGH,
                "Review documented authorization and contractual scope of federation agreements.",
            ),
            AssuranceControl(
                "ADS-FED-004",
                "federation_claims_governed",
                "Federated attribute release",
                Severity.HIGH,
                "Document approved identity attribute release and data-minimization requirements.",
            ),
            AssuranceControl(
                "ADS-FED-005",
                "federation_signing_key_lifecycle_reviewed",
                "Federation signing-key lifecycle",
                Severity.HIGH,
                "Verify approved signing-key custody, renewal and retirement procedures.",
            ),
            AssuranceControl(
                "ADS-FED-006",
                "federation_expiry_monitoring_verified",
                "Federation expiry monitoring",
                Severity.MEDIUM,
                "Verify alert ownership for federation certificate and agreement expiration.",
            ),
            AssuranceControl(
                "ADS-FED-007",
                "federation_access_termination_verified",
                "Federated access termination",
                Severity.HIGH,
                "Review records confirming termination of obsolete federation relationships.",
            ),
            AssuranceControl(
                "ADS-FED-008",
                "federation_change_testing_verified",
                "Federation change testing",
                Severity.HIGH,
                "Require non-production validation records for federation configuration changes.",
            ),
            AssuranceControl(
                "ADS-FED-009",
                "federation_outage_procedures_tested",
                "Federation outage procedures",
                Severity.HIGH,
                "Exercise approved federation service continuity and recovery procedures.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-REC", "directory_recovery", "Directory Recovery Governance", (
            AssuranceControl(
                "ADS-REC-001",
                "recovery_objectives_approved",
                "Directory recovery objectives",
                Severity.HIGH,
                "Approve measurable recovery time and recovery point objectives for directory "
                "services.",
            ),
            AssuranceControl(
                "ADS-REC-002",
                "recovery_plan_documented",
                "Directory recovery plan",
                Severity.HIGH,
                "Maintain an approved directory service disaster-recovery plan with assigned roles.",
            ),
            AssuranceControl(
                "ADS-REC-003",
                "recovery_backups_isolated",
                "Recovery backup isolation",
                Severity.HIGH,
                "Verify documented separation of recovery backup storage from routine "
                "administration.",
            ),
            AssuranceControl(
                "ADS-REC-004",
                "recovery_backup_integrity_verified",
                "Recovery backup integrity",
                Severity.HIGH,
                "Review backup integrity verification records and escalation of discrepancies.",
            ),
            AssuranceControl(
                "ADS-REC-005",
                "recovery_exercises_documented",
                "Directory recovery exercises",
                Severity.HIGH,
                "Conduct authorized recovery exercises in an isolated environment and record "
                "outcomes.",
            ),
            AssuranceControl(
                "ADS-REC-006",
                "recovery_dependencies_documented",
                "Recovery dependency inventory",
                Severity.MEDIUM,
                "Document dependencies required to restore directory services.",
            ),
            AssuranceControl(
                "ADS-REC-007",
                "recovery_contact_roster_reviewed",
                "Recovery contact roster",
                Severity.MEDIUM,
                "Review recovery responsibilities and emergency contact availability.",
            ),
            AssuranceControl(
                "ADS-REC-008",
                "recovery_evidence_retained",
                "Recovery evidence retention",
                Severity.MEDIUM,
                "Retain approved recovery exercise records and corrective action evidence.",
            ),
            AssuranceControl(
                "ADS-REC-009",
                "recovery_findings_closed",
                "Recovery corrective action",
                Severity.HIGH,
                "Track failed recovery test objectives to verified resolution.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-END", "endpoint_governance", "Domain Endpoint Governance", (
            AssuranceControl(
                "ADS-END-001",
                "endpoint_enrollment_authorized",
                "Domain endpoint enrollment authorization",
                Severity.HIGH,
                "Require approved enrollment of managed endpoints into organizational directory "
                "services.",
            ),
            AssuranceControl(
                "ADS-END-002",
                "endpoint_inventory_reconciled",
                "Domain endpoint inventory reconciliation",
                Severity.HIGH,
                "Reconcile authorized endpoint inventory with directory asset records.",
            ),
            AssuranceControl(
                "ADS-END-003",
                "endpoint_ownership_recorded",
                "Endpoint ownership assignment",
                Severity.MEDIUM,
                "Record accountable owners for managed endpoints.",
            ),
            AssuranceControl(
                "ADS-END-004",
                "endpoint_baseline_compliance_reviewed",
                "Endpoint baseline assurance",
                Severity.HIGH,
                "Review approved endpoint security-baseline compliance evidence and exceptions.",
            ),
            AssuranceControl(
                "ADS-END-005",
                "endpoint_patch_exceptions_approved",
                "Endpoint patch exception governance",
                Severity.HIGH,
                "Require risk approval, expiry and follow-up for endpoint patch exceptions.",
            ),
            AssuranceControl(
                "ADS-END-006",
                "endpoint_protection_health_reviewed",
                "Endpoint protection health review",
                Severity.HIGH,
                "Review managed endpoint protection health and follow up on documented gaps.",
            ),
            AssuranceControl(
                "ADS-END-007",
                "endpoint_disk_protection_reviewed",
                "Endpoint storage protection review",
                Severity.HIGH,
                "Review evidence of approved storage protection for managed endpoints.",
            ),
            AssuranceControl(
                "ADS-END-008",
                "endpoint_retirement_verified",
                "Endpoint retirement verification",
                Severity.HIGH,
                "Verify removal of retired endpoint identities and disposition of associated "
                "records.",
            ),
            AssuranceControl(
                "ADS-END-009",
                "endpoint_support_lifecycle_reviewed",
                "Endpoint support lifecycle",
                Severity.MEDIUM,
                "Review supported operating-system lifecycle and approved replacement plans.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-CHG", "change_assurance", "Directory Change Assurance", (
            AssuranceControl(
                "ADS-CHG-001",
                "directory_change_register_maintained",
                "Directory change register",
                Severity.MEDIUM,
                "Maintain an auditable register of planned and completed directory service changes.",
            ),
            AssuranceControl(
                "ADS-CHG-002",
                "directory_change_risk_reviewed",
                "Directory change risk review",
                Severity.HIGH,
                "Document security and availability risk assessment before material changes.",
            ),
            AssuranceControl(
                "ADS-CHG-003",
                "directory_change_peer_reviewed",
                "Directory peer review",
                Severity.HIGH,
                "Require independent peer review of material directory configuration changes.",
            ),
            AssuranceControl(
                "ADS-CHG-004",
                "directory_change_test_evidence_retained",
                "Directory change test evidence",
                Severity.HIGH,
                "Retain non-production validation evidence for material directory changes.",
            ),
            AssuranceControl(
                "ADS-CHG-005",
                "directory_change_rollback_approved",
                "Directory change rollback approval",
                Severity.HIGH,
                "Approve rollback criteria and procedures before implementing material changes.",
            ),
            AssuranceControl(
                "ADS-CHG-006",
                "directory_change_post_validation_verified",
                "Directory post-change assurance",
                Severity.HIGH,
                "Review post-change validation against approved acceptance criteria.",
            ),
            AssuranceControl(
                "ADS-CHG-007",
                "directory_emergency_changes_reviewed",
                "Directory emergency change review",
                Severity.HIGH,
                "Review emergency changes retrospectively with documented authorization and "
                "outcomes.",
            ),
            AssuranceControl(
                "ADS-CHG-008",
                "directory_change_drift_reviewed",
                "Directory configuration drift review",
                Severity.HIGH,
                "Review documented configuration deviations against approved change records.",
            ),
            AssuranceControl(
                "ADS-CHG-009",
                "directory_change_closure_verified",
                "Directory change closure",
                Severity.MEDIUM,
                "Close changes only after evidence, approvals and outstanding actions are recorded.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-IR", "incident_readiness", "Directory Incident Readiness", (
            AssuranceControl(
                "ADS-IR-001",
                "identity_incident_plan_approved",
                "Identity incident response plan",
                Severity.HIGH,
                "Approve a response plan for directory and identity service security incidents.",
            ),
            AssuranceControl(
                "ADS-IR-002",
                "identity_incident_roles_assigned",
                "Identity incident responsibilities",
                Severity.MEDIUM,
                "Assign incident roles, decision authorities and escalation contacts.",
            ),
            AssuranceControl(
                "ADS-IR-003",
                "identity_incident_triage_reviewed",
                "Identity incident triage procedure",
                Severity.HIGH,
                "Review documented incident classification and triage procedures.",
            ),
            AssuranceControl(
                "ADS-IR-004",
                "identity_incident_evidence_handling_reviewed",
                "Identity incident evidence handling",
                Severity.HIGH,
                "Maintain evidence preservation and access procedures for identity incidents.",
            ),
            AssuranceControl(
                "ADS-IR-005",
                "identity_incident_communications_tested",
                "Identity incident communications",
                Severity.MEDIUM,
                "Exercise escalation and communication procedures with relevant stakeholders.",
            ),
            AssuranceControl(
                "ADS-IR-006",
                "identity_incident_containment_approved",
                "Identity incident containment authority",
                Severity.HIGH,
                "Maintain preapproved decision and authorization procedures for containment.",
            ),
            AssuranceControl(
                "ADS-IR-007",
                "identity_incident_recovery_handoff_tested",
                "Identity incident recovery handoff",
                Severity.HIGH,
                "Exercise handoff from incident response to authorized recovery personnel.",
            ),
            AssuranceControl(
                "ADS-IR-008",
                "identity_incident_exercises_completed",
                "Identity response exercises",
                Severity.HIGH,
                "Conduct documented tabletop exercises and assess readiness against response "
                "objectives.",
            ),
            AssuranceControl(
                "ADS-IR-009",
                "identity_incident_lessons_tracked",
                "Identity incident corrective action",
                Severity.MEDIUM,
                "Track incident lessons and exercise findings to documented remediation.",
            ),
        ),
    ),
    AssuranceGroup(
        "ADS-DAT", "evidence_governance", "Directory Evidence Governance", (
            AssuranceControl(
                "ADS-DAT-001",
                "evidence_collection_scope_approved",
                "Assessment evidence scope approval",
                Severity.HIGH,
                "Document authorized scope and purpose before obtaining directory assessment "
                "evidence.",
            ),
            AssuranceControl(
                "ADS-DAT-002",
                "evidence_owner_approval_recorded",
                "Evidence owner approval",
                Severity.HIGH,
                "Retain approval from the accountable owner for supplied assessment evidence.",
            ),
            AssuranceControl(
                "ADS-DAT-003",
                "evidence_provenance_documented",
                "Evidence provenance documentation",
                Severity.HIGH,
                "Record source identity, collection date and accountable custodian for each "
                "evidence set.",
            ),
            AssuranceControl(
                "ADS-DAT-004",
                "evidence_currency_reviewed",
                "Evidence currency review",
                Severity.MEDIUM,
                "Review assessment evidence recency against approved acceptance criteria.",
            ),
            AssuranceControl(
                "ADS-DAT-005",
                "evidence_access_restricted",
                "Evidence storage access review",
                Severity.HIGH,
                "Restrict access to assessment evidence and reports to approved roles.",
            ),
            AssuranceControl(
                "ADS-DAT-006",
                "evidence_sensitive_data_minimized",
                "Evidence data minimization",
                Severity.HIGH,
                "Avoid unnecessary personal information, secrets and sensitive records in "
                "assessment exports.",
            ),
            AssuranceControl(
                "ADS-DAT-007",
                "evidence_retention_approved",
                "Evidence retention schedule",
                Severity.MEDIUM,
                "Approve retention periods and secure disposition procedures for assessment "
                "evidence.",
            ),
            AssuranceControl(
                "ADS-DAT-008",
                "evidence_disposal_verified",
                "Evidence disposal verification",
                Severity.MEDIUM,
                "Record verified disposal of evidence that exceeds its approved retention period.",
            ),
            AssuranceControl(
                "ADS-DAT-009",
                "evidence_exceptions_approved",
                "Evidence exception governance",
                Severity.HIGH,
                "Document deviations from evidence-handling requirements with accountable approval.",
            ),
        ),
    ),
)

ASSURANCE_IDS = frozenset(
    control.identifier for group in ASSURANCE_GROUPS for control in group.controls
)
