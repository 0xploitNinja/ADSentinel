from adsentinel.core.assurance_catalog import ASSURANCE_GROUPS
from adsentinel.core.baseline import SecurityBaseline
from adsentinel.core.engine import AssessmentEngine
from adsentinel.modules.access_control import AccessControlAudit
from adsentinel.modules.account_governance import AccountGovernanceAudit
from adsentinel.modules.account_lockout import AccountLockoutAudit
from adsentinel.modules.assurance import AssuranceAudit
from adsentinel.modules.audit_logging import AuditLoggingAudit
from adsentinel.modules.authentication import AuthenticationAudit
from adsentinel.modules.certificate_services import CertificateServicesAudit
from adsentinel.modules.domain_controller import DomainControllerAudit
from adsentinel.modules.group_policy import GroupPolicyAudit
from adsentinel.modules.password_age import PasswordAgeAudit
from adsentinel.modules.password_policy import PasswordPolicyAudit
from adsentinel.modules.privileged_access import PrivilegedAccessAudit
from adsentinel.modules.service_accounts import ServiceAccountAudit


def build_engine(
    baseline: SecurityBaseline | None = None,
) -> AssessmentEngine:

    baseline = baseline or SecurityBaseline()

    engine = AssessmentEngine()

    engine.register(
        PasswordPolicyAudit(baseline.password_policy)
    )

    engine.register(
        AccountLockoutAudit(baseline.account_lockout_policy)
    )

    engine.register(
        PasswordAgeAudit(baseline.password_age_policy)
    )

    engine.register(
        AccountGovernanceAudit(baseline.account_governance)
    )

    engine.register(
        PrivilegedAccessAudit(baseline.privileged_access)
    )

    engine.register(
        ServiceAccountAudit(baseline.service_accounts)
    )

    engine.register(AuthenticationAudit(baseline.authentication))

    engine.register(DomainControllerAudit(baseline.domain_controller))

    engine.register(GroupPolicyAudit(baseline.group_policy))

    engine.register(AuditLoggingAudit(baseline.audit_logging))

    engine.register(
        CertificateServicesAudit(baseline.certificate_services)
    )

    engine.register(
        AccessControlAudit(baseline.access_control)
    )

    for group in ASSURANCE_GROUPS:
        engine.register(AssuranceAudit(group, getattr(baseline, group.section)))

    return engine
