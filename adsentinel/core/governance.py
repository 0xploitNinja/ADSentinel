from typing import Any

from adsentinel.core.models import Status


def evaluate_attestation(
    observed: Any,
    evidence: Any,
    required: bool = True,
) -> Status:
    """Evaluate an offline governance attestation."""

    if not required:
        return Status.NOT_APPLICABLE

    if observed is not None and type(observed) is not bool:
        return Status.ERROR

    if evidence is not None and not isinstance(evidence, str):
        return Status.ERROR

    if observed is None or not evidence or not evidence.strip():
        return Status.NOT_ASSESSED

    return Status.PASS if observed else Status.FAIL
