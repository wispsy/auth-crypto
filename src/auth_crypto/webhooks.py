"""Canonical HMAC-SHA256 webhook signing and replay-window verification."""

from collections.abc import Sequence
import hashlib
import hmac
import time

from ._codec import require_non_empty_bytes
from .errors import InvalidKeyError
from .secrets import constant_time_equal

_SHA256_HEX_LEN = 64


def _validate_version(version: str) -> str:
    if (
        not isinstance(version, str)
        or not version
        or not version.isascii()
        or any(ch in version or ch.isspace() for ch in ",=")
    ):
        raise ValueError("version must be a non-empty ASCII token without whitespace, ',' or '='")
    return version


def _validate_context_part(value: str | None, *, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be str or None")
    if any(ch in value for ch in "\r\n\x00"):
        raise ValueError(f"{name} must not contain CR, LF, or NUL bytes")
    return value


def _canonical_signing_input(
    payload: bytes,
    timestamp: int,
    *,
    method: str | None = None,
    path: str | None = None,
) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp must be a non-negative integer")
    payload_bytes = bytes(payload)

    if method is None and path is None:
        return f"{timestamp}.".encode("ascii") + payload_bytes

    norm_method = _validate_context_part(method, name="method").strip().upper()
    norm_path = _validate_context_part(path, name="path")
    prefix = f"{timestamp}:m={len(norm_method)}:{norm_method}:p={len(norm_path)}:{norm_path}:".encode("utf-8")
    return prefix + payload_bytes


def _normalize_secrets(secret: bytes | Sequence[bytes]) -> list[bytes]:
    if isinstance(secret, (bytes, bytearray)):
        return [require_non_empty_bytes(bytes(secret), name="secret")]
    if isinstance(secret, (str, bytes)) or not isinstance(secret, Sequence):
        raise InvalidKeyError("secret must be bytes or a non-empty sequence of bytes")
    if not secret:
        raise InvalidKeyError("secret sequence must not be empty")
    return [require_non_empty_bytes(item, name="secret") for item in secret]


def _parse_header(header: str, *, version: str) -> tuple[int, list[str]] | None:
    if not isinstance(header, str) or not header:
        return None
    timestamp: int | None = None
    signatures: list[str] = []
    for raw_part in header.split(","):
        part = raw_part.strip()
        if "=" not in part:
            return None
        key, val = part.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "t":
            if timestamp is not None or not val.isdecimal():
                return None
            try:
                timestamp = int(val)
            except ValueError:
                return None
        elif key == version:
            if len(val) != _SHA256_HEX_LEN:
                return None
            try:
                bytes.fromhex(val)
            except ValueError:
                return None
            signatures.append(val.lower())
    if timestamp is None or not signatures:
        return None
    return timestamp, signatures


def sign_webhook(
    payload: bytes,
    secret: bytes,
    *,
    timestamp: int | None = None,
    version: str = "v1",
    method: str | None = None,
    path: str | None = None,
) -> str:
    """Sign ``payload`` and return a header formatted as ``t=<ts>,<version>=<hex_sig>``.

    When ``method`` and/or ``path`` are provided, they are unambiguously bound
    into the canonical signing input alongside the timestamp and payload.
    """
    ver = _validate_version(version)
    secret_bytes = require_non_empty_bytes(secret, name="secret")
    ts = int(time.time()) if timestamp is None else timestamp
    signing_input = _canonical_signing_input(payload, ts, method=method, path=path)
    sig_hex = hmac.new(secret_bytes, signing_input, hashlib.sha256).hexdigest()
    return f"t={ts},{ver}={sig_hex}"


def verify_webhook(
    payload: bytes,
    header: str,
    secret: bytes | Sequence[bytes],
    *,
    tolerance: int = 300,
    version: str = "v1",
    method: str | None = None,
    path: str | None = None,
    future_leeway: int = 60,
) -> bool:
    """Verify a webhook header signature and replay window in constant time.

    Accepts a single secret or a sequence of secrets for zero-downtime key rotation.
    """
    ver = _validate_version(version)
    secrets_list = _normalize_secrets(secret)
    if isinstance(tolerance, bool) or not isinstance(tolerance, int) or tolerance < 0:
        raise ValueError("tolerance must be a non-negative integer")
    if isinstance(future_leeway, bool) or not isinstance(future_leeway, int) or future_leeway < 0:
        raise ValueError("future_leeway must be a non-negative integer")

    # Validate method/path up front even if header parsing fails later.
    if method is not None:
        _validate_context_part(method, name="method")
    if path is not None:
        _validate_context_part(path, name="path")

    parsed = _parse_header(header, version=ver)
    if parsed is None:
        return False
    ts, signatures = parsed

    now = int(time.time())
    if ts > now + future_leeway or now - ts > tolerance:
        return False

    signing_input = _canonical_signing_input(payload, ts, method=method, path=path)
    matched = False
    for sec in secrets_list:
        expected = hmac.new(sec, signing_input, hashlib.sha256).hexdigest()
        for candidate in signatures:
            matched |= constant_time_equal(candidate, expected)
    return matched
