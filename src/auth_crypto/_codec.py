"""Internal shared encoding, digest, and key-validation helpers."""

import base64
import binascii
from collections.abc import Callable
import hashlib
from typing import Any

from .errors import InvalidKeyError, InvalidTokenError, UnsupportedAlgorithmError

_HMAC_DIGESTS: dict[str, Callable[[], Any]] = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}


def resolve_hmac_digest(digest: str) -> tuple[str, Callable[[], Any]]:
    """Validate and resolve an allowlisted HMAC digest name."""
    if not isinstance(digest, str):
        raise UnsupportedAlgorithmError(f"Unsupported digest algorithm: {digest!r}")
    normalized = digest.lower()
    factory = _HMAC_DIGESTS.get(normalized)
    if factory is None:
        raise UnsupportedAlgorithmError(f"Unsupported digest algorithm: {digest!r}")
    return normalized, factory


def require_non_empty_bytes(value: bytes, *, name: str = "key") -> bytes:
    """Validate that ``value`` is non-empty bytes-like and return ``bytes``."""
    if not isinstance(value, (bytes, bytearray)):
        raise InvalidKeyError(f"{name} must be bytes")
    raw = bytes(value)
    if not raw:
        raise InvalidKeyError(f"{name} must not be empty")
    return raw


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Strictly decode an unpadded URL-safe base64 segment."""
    if not isinstance(segment, str) or not segment or not segment.isascii():
        raise InvalidTokenError("Invalid base64url segment")
    if "=" in segment:
        raise InvalidTokenError("Unexpected padding in base64url segment")
    if any(ch in segment for ch in "+/ \t\r\n"):
        raise InvalidTokenError("Invalid character in base64url segment")
    pad_len = (-len(segment)) % 4
    if pad_len == 3:
        raise InvalidTokenError("Malformed base64url length")
    padded = segment + ("=" * pad_len)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise InvalidTokenError("Malformed base64url encoding") from exc
    if b64url_encode(decoded) != segment:
        raise InvalidTokenError("Non-canonical base64url encoding")
    return decoded
