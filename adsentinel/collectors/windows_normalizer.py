from pydantic import ValidationError

from adsentinel.collectors.base import CollectionError
from adsentinel.core.configuration import (
    AccountLockoutPolicy,
    DomainConfiguration,
    PasswordAgePolicy,
    PasswordPolicy,
)


def normalize_boolean(
    settings: dict[str, int],
    field: str,
) -> bool | None:
    """Normalize a Windows Boolean policy value."""

    value = settings.get(field)

    if value is None:
        return None

    if type(value) is not int or value not in (0, 1):
        raise CollectionError(
            f"Invalid Boolean policy value for {field}."
        )

    return bool(value)


def normalize_windows_policy(
    settings: dict[str, int],
    *,
    domain: str,
) -> DomainConfiguration:
    """Normalize supplied Windows security policy evidence."""

    try:
        return DomainConfiguration(
            domain=domain,
            password_policy=PasswordPolicy(
                minimum_password_length=settings.get(
                    "MinimumPasswordLength"
                ),
                password_history_count=settings.get(
                    "PasswordHistorySize"
                ),
                complexity_enabled=normalize_boolean(
                    settings,
                    "PasswordComplexity",
                ),
                reversible_encryption_enabled=normalize_boolean(
                    settings,
                    "ClearTextPassword",
                ),
            ),
            account_lockout_policy=AccountLockoutPolicy(
                lockout_threshold=settings.get(
                    "LockoutBadCount"
                ),
                lockout_duration_minutes=settings.get(
                    "LockoutDuration"
                ),
                reset_counter_minutes=settings.get(
                    "ResetLockoutCount"
                ),
            ),
            password_age_policy=PasswordAgePolicy(
                minimum_password_age_days=settings.get(
                    "MinimumPasswordAge"
                ),
                maximum_password_age_days=settings.get(
                    "MaximumPasswordAge"
                ),
            ),
        )

    except ValidationError:
        raise CollectionError(
            "Windows policy values failed schema validation."
        ) from None
