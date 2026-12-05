"""Constant-time comparison, CSPRNG helpers, and API key utilities."""

import hashlib
import hmac
import secrets

_MIN_API_KEY_BYTES = 16


def _validate_positive_int(value: int, *, name: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def constant_time_equal(a: str | bytes, b: str | bytes) -> bool:
    """Compare two strings or byte sequences in constant time.

    Mixed ``str`` and ``bytes`` comparisons raise ``TypeError``.
    """
    if isinstance(a, str) and isinstance(b, str):
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    if isinstance(a, (bytes, bytearray, memoryview)) and isinstance(b, (bytes, bytearray, memoryview)):
        return hmac.compare_digest(a, b)
    raise TypeError("constant_time_equal arguments must both be str or both be bytes-like")


def random_bytes(n: int = 32) -> bytes:
    """Return ``n`` cryptographically secure random bytes."""
    count = _validate_positive_int(n, name="n")
    return secrets.token_bytes(count)


def random_token(n_bytes: int = 32) -> str:
    """Return a URL-safe random token generated from ``n_bytes`` of entropy."""
    count = _validate_positive_int(n_bytes, name="n_bytes")
    return secrets.token_urlsafe(count)


def generate_api_key(prefix: str = "wsp", *, n_bytes: int = 32) -> tuple[str, str]:
    """Generate a prefixed API key and its SHA-256 hex digest.

    Returns ``(plaintext_key, sha256_hex_digest)``. Persist only the digest.
    """
    if not isinstance(prefix, str) or not prefix:
        raise ValueError("prefix must be a non-empty string")
    if not prefix.isascii() or any(ch.isspace() for ch in prefix):
        raise ValueError("prefix must contain only non-whitespace ASCII characters")
    count = _validate_positive_int(n_bytes, name="n_bytes", minimum=_MIN_API_KEY_BYTES)
    plaintext = f"{prefix}_{secrets.token_urlsafe(count)}"
    return plaintext, hash_api_key(plaintext)


def hash_api_key(key: str) -> str:
    """Return the SHA-256 hex digest of an API key for storage/lookup."""
    if not isinstance(key, str) or not key:
        raise ValueError("key must be a non-empty string")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
