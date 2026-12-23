from typing import Any

from adsentinel.core.models import Status


def evaluate_boolean(
    observed: Any,
    expected: bool,
) -> Status:
    """Compare a supplied Boolean setting with its baseline."""

    if type(expected) is not bool:
        return Status.ERROR

    if observed is None:
        return Status.NOT_ASSESSED

    if type(observed) is not bool:
        return Status.ERROR

    return Status.PASS if observed == expected else Status.FAIL
