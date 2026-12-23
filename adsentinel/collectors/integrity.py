from hashlib import sha256
from hmac import compare_digest


def fingerprint_evidence(content: bytes) -> str:
    """Generate a SHA-256 fingerprint of evidence content."""

    return sha256(content).hexdigest()


def verify_fingerprint(
    content: bytes,
    expected: str,
) -> bool:
    """Compare evidence against an expected SHA-256 fingerprint."""

    if len(expected) != 64:
        return False

    if any(char not in "0123456789abcdef" for char in expected):
        return False

    return compare_digest(
        fingerprint_evidence(content),
        expected,
    )
