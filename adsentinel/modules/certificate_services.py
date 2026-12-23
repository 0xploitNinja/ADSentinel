from typing import Any

from adsentinel.core.base import AuditModule
from adsentinel.core.baseline import CertificateServicesBaseline
from adsentinel.core.governance import evaluate_attestation
from adsentinel.core.models import Finding, Severity, Status


class CertificateServicesAudit(AuditModule):
    module_id = "ADS-CS"
    name = "Certificate Services Governance"
    category = "Certificate Services Security"
    description = (
        "Reviews supplied certificate services security "
        "assurance and governance evidence."
    )

    def __init__(
        self,
        baseline: CertificateServicesBaseline | None = None,
    ):
        self.baseline = baseline or CertificateServicesBaseline()

    def assess(
        self,
        configuration: dict[str, Any],
    ) -> list[Finding]:

        policy = configuration.get("certificate_services", {})
        references = policy.get("evidence_references", {})

        controls = [
            (
                "ADS-CS-001",
                "Certificate Authority Inventory",
                "ca_inventory_documented",
                Severity.MEDIUM,
                "Maintain an approved certificate authority inventory.",
            ),
            (
                "ADS-CS-002",
                "Certificate Template Governance",
                "certificate_templates_reviewed",
                Severity.HIGH,
                "Perform documented certificate template governance reviews.",
            ),
            (
                "ADS-CS-003",
                "Enrollment Authorization Review",
                "enrollment_authorization_reviewed",
                Severity.HIGH,
                "Review enrollment authorization against approved access policies.",
            ),
            (
                "ADS-CS-004",
                "Certificate Issuance Policy",
                "certificate_issuance_policy_reviewed",
                Severity.HIGH,
                "Maintain and periodically review certificate issuance policies.",
            ),
            (
                "ADS-CS-005",
                "CA Administrative Access Review",
                "ca_administrative_access_reviewed",
                Severity.HIGH,
                "Review administrative access against approved privileged roles.",
            ),
            (
                "ADS-CS-006",
                "Certificate Authentication Policy",
                "certificate_authentication_policy_reviewed",
                Severity.HIGH,
                "Review certificate authentication against organizational policy.",
            ),
            (
                "ADS-CS-007",
                "Certificate Mapping Policy Review",
                "certificate_mapping_policy_reviewed",
                Severity.HIGH,
                "Validate certificate mapping policy through approved reviews.",
            ),
            (
                "ADS-CS-008",
                "Certificate Enrollment Transport Security",
                "enrollment_transport_security_verified",
                Severity.HIGH,
                "Verify enrollment transport against approved security standards.",
            ),
            (
                "ADS-CS-009",
                "CA Private Key Protection",
                "ca_private_key_protection_verified",
                Severity.HIGH,
                "Maintain documented private key protection requirements.",
            ),
            (
                "ADS-CS-010",
                "Cryptographic Baseline Compliance",
                "cryptographic_baseline_verified",
                Severity.HIGH,
                "Review cryptographic settings against the approved baseline.",
            ),
            (
                "ADS-CS-011",
                "Certificate Validity Policy",
                "certificate_validity_policy_reviewed",
                Severity.MEDIUM,
                "Maintain approved certificate validity and renewal policies.",
            ),
            (
                "ADS-CS-012",
                "Certificate Revocation Management",
                "certificate_revocation_verified",
                Severity.HIGH,
                "Verify documented certificate revocation procedures.",
            ),
            (
                "ADS-CS-013",
                "CA Security Audit Logging",
                "ca_audit_logging_verified",
                Severity.MEDIUM,
                "Review CA audit logging and monitoring evidence.",
            ),
            (
                "ADS-CS-014",
                "CA Backup and Recovery",
                "ca_backup_recovery_verified",
                Severity.MEDIUM,
                "Maintain approved CA backup and recovery validation records.",
            ),
            (
                "ADS-CS-015",
                "Certificate Lifecycle Management",
                "certificate_lifecycle_reviewed",
                Severity.MEDIUM,
                "Review certificate lifecycle and retirement procedures.",
            ),
        ]

        findings = []

        for control_id, title, key, severity, remediation in controls:
            observed = policy.get(key)
            evidence = references.get(key)
            required = getattr(self.baseline, key)

            status = evaluate_attestation(
                observed,
                evidence,
                required,
            )

            findings.append(
                Finding(
                    finding_id=control_id,
                    assessment_method="manual_attestation",
                    evidence_reference=(
                        evidence
                        if required
                        and isinstance(evidence, str)
                        and evidence.strip()
                        else None
                    ),
                    title=title,
                    category=self.category,
                    severity=severity,
                    status=status,
                    description=(
                        f"Reviews supplied certificate services "
                        f"assurance evidence for {title.lower()}."
                    ),
                    observed_value=observed if required else None,
                    expected_value=True if required else None,
                    impact=(
                        "Certificate services security assurance "
                        "requirement not satisfied."
                        if status == Status.FAIL
                        else ""
                    ),
                    remediation=(
                        remediation if status == Status.FAIL else ""
                    ),
                    verification=(
                        "Review approved certificate services policies, "
                        "administrative records and supporting evidence. "
                        "Independent infrastructure verification is required "
                        "to establish effective security."
                    ),
                )
            )

        return findings
