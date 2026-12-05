"""HS256 / HS384 / HS512 JWT encoding, decoding, and claims validation."""

from collections.abc import Mapping, Sequence
import hmac
import json
import math
import time
from typing import Any, Literal

from ._codec import b64url_decode, b64url_encode, require_non_empty_bytes, resolve_hmac_digest
from .errors import (
    ExpiredTokenError,
    InvalidAlgorithmError,
    InvalidClaimError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
    NotYetValidError,
    UnsupportedAlgorithmError,
)
from .protocols import KeyResolver
from .secrets import constant_time_equal

JWTAlg = Literal["HS256", "HS384", "HS512"]

_JWT_DIGESTS: dict[str, str] = {
    "HS256": "sha256",
    "HS384": "sha384",
    "HS512": "sha512",
}

# RFC 7518 Section 3.2: HMAC key length MUST be >= hash output size.
_JWT_MIN_KEY_BYTES: dict[str, int] = {
    "HS256": 32,
    "HS384": 48,
    "HS512": 64,
}


def _encode_json_segment(obj: Mapping[str, Any], *, label: str) -> str:
    try:
        raw = json.dumps(
            dict(obj),
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be strictly JSON-serializable") from exc
    return b64url_encode(raw)


def _decode_json_segment(segment: str, *, label: str) -> dict[str, Any]:
    raw = b64url_decode(segment)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise InvalidTokenError(f"Malformed JWT {label}") from exc
    if not isinstance(parsed, dict):
        raise InvalidTokenError(f"JWT {label} must be a JSON object")
    return parsed


def _split_jwt(token: str) -> tuple[str, str, str]:
    if not isinstance(token, str) or not token.isascii():
        raise InvalidTokenError("Malformed JWT")
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidTokenError("JWT must have 3 dot-separated segments")
    return parts[0], parts[1], parts[2]


def _numeric_claim(payload: Mapping[str, Any], name: str) -> float:
    value = payload[name]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            number = float(value)
        except OverflowError:
            pass
        else:
            if math.isfinite(number):
                return number
    raise InvalidClaimError(f"JWT claim {name!r} must be a finite number")


def _validate_algorithms(algorithms: Sequence[JWTAlg]) -> frozenset[str]:
    if isinstance(algorithms, (str, bytes)) or not isinstance(algorithms, Sequence) or not algorithms:
        raise UnsupportedAlgorithmError("algorithms must be a non-empty sequence of JWT algorithms")
    allowed: set[str] = set()
    for alg in algorithms:
        if not isinstance(alg, str) or alg not in _JWT_DIGESTS:
            raise UnsupportedAlgorithmError(f"Unsupported JWT algorithm in allowlist: {alg!r}")
        allowed.add(alg)
    return frozenset(allowed)


def encode_jwt(
    payload: Mapping[str, Any],
    key: bytes,
    *,
    alg: JWTAlg = "HS256",
    kid: str | None = None,
    headers: Mapping[str, Any] | None = None,
) -> str:
    """Encode and HMAC-sign a JWT using ``alg`` (HS256, HS384, or HS512)."""
    digest_name = _JWT_DIGESTS.get(alg)
    if digest_name is None:
        raise UnsupportedAlgorithmError(f"Unsupported JWT algorithm: {alg!r}")
    key_bytes = require_non_empty_bytes(key, name="key")
    min_key_bytes = _JWT_MIN_KEY_BYTES[alg]
    if len(key_bytes) < min_key_bytes:
        raise InvalidKeyError(f"Key for {alg} must be at least {min_key_bytes} bytes")
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a mapping")

    header: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if headers is not None:
        if not isinstance(headers, Mapping):
            raise TypeError("headers must be a mapping")
        if "alg" in headers and headers["alg"] != alg:
            raise ValueError("headers['alg'] conflicts with alg argument")
        if "crit" in headers:
            raise ValueError("Critical header extensions ('crit') are not supported")
        header.update(headers)
        header["alg"] = alg

    if kid is not None:
        if not isinstance(kid, str) or not kid:
            raise InvalidKeyError("kid must be a non-empty string")
        header["kid"] = kid

    header_seg = _encode_json_segment(header, label="header")
    payload_seg = _encode_json_segment(payload, label="payload")
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    _, factory = resolve_hmac_digest(digest_name)
    sig = hmac.new(key_bytes, signing_input, factory).digest()
    return f"{header_seg}.{payload_seg}.{b64url_encode(sig)}"


def peek_jwt_header(token: str) -> dict[str, Any]:
    """Decode and return the unverified JWT header dictionary."""
    header_seg, _, _ = _split_jwt(token)
    return _decode_json_segment(header_seg, label="header")


def decode_jwt(
    token: str,
    key: bytes | KeyResolver,
    *,
    algorithms: Sequence[JWTAlg] = ("HS256",),
    leeway: int = 0,
    issuer: str | None = None,
    audience: str | Sequence[str] | None = None,
    require: Sequence[str] = ("exp",),
    verify_exp: bool = True,
    verify_nbf: bool = True,
    verify_iat: bool = False,
) -> dict[str, Any]:
    """Verify a JWT signature, algorithm allowlist, and claims, returning its payload."""
    allowed_algs = _validate_algorithms(algorithms)
    if isinstance(leeway, bool) or not isinstance(leeway, (int, float)) or not math.isfinite(leeway) or leeway < 0:
        raise ValueError("leeway must be a finite non-negative number")
    if isinstance(require, (str, bytes)):
        raise TypeError("require must be a sequence of claim names")

    static_key: bytes | None = None
    if not callable(key):
        static_key = require_non_empty_bytes(key, name="key")
        min_allowed = min(_JWT_MIN_KEY_BYTES[a] for a in allowed_algs)
        if len(static_key) < min_allowed:
            raise InvalidKeyError(f"Key must be at least {min_allowed} bytes for allowed algorithms")

    header_seg, payload_seg, sig_seg = _split_jwt(token)
    header = _decode_json_segment(header_seg, label="header")

    if "crit" in header:
        raise InvalidTokenError("Unsupported critical header extension ('crit')")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in allowed_algs:
        raise InvalidAlgorithmError(f"JWT algorithm {alg!r} is not allowed")

    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise InvalidTokenError("JWT 'kid' header must be a string")

    sig = b64url_decode(sig_seg)
    min_key_bytes = _JWT_MIN_KEY_BYTES[alg]
    if static_key is not None:
        key_bytes = static_key
    else:
        try:
            resolved_key = key(kid)
            key_bytes = require_non_empty_bytes(resolved_key, name="key")
        except (InvalidKeyError, KeyError) as exc:
            raise InvalidTokenError("Unable to resolve verification key for token") from exc
    if len(key_bytes) < min_key_bytes:
        raise InvalidTokenError(f"Verification key for {alg} must be at least {min_key_bytes} bytes")

    _, factory = resolve_hmac_digest(_JWT_DIGESTS[alg])
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    expected_sig = hmac.new(key_bytes, signing_input, factory).digest()
    if not constant_time_equal(sig, expected_sig):
        raise InvalidSignatureError("JWT signature verification failed")

    payload = _decode_json_segment(payload_seg, label="payload")

    for claim in require:
        if claim not in payload:
            raise InvalidClaimError(f"Missing required claim: {claim!r}")

    now = time.time()
    if verify_exp and "exp" in payload:
        exp = _numeric_claim(payload, "exp")
        if now >= exp + leeway:
            raise ExpiredTokenError("JWT has expired")

    if verify_nbf and "nbf" in payload:
        nbf = _numeric_claim(payload, "nbf")
        if now + leeway < nbf:
            raise NotYetValidError("JWT is not yet valid")

    if "iat" in payload:
        iat = _numeric_claim(payload, "iat")
        if verify_iat and now + leeway < iat:
            raise NotYetValidError("JWT issued in the future")

    if issuer is not None:
        if payload.get("iss") != issuer:
            raise InvalidClaimError("JWT issuer mismatch")

    if audience is not None:
        expected_auds = (
            {audience}
            if isinstance(audience, str)
            else set(audience)
        )
        if not expected_auds or any(not isinstance(item, str) or not item for item in expected_auds):
            raise ValueError("audience must contain non-empty strings")

        token_aud = payload.get("aud")
        if isinstance(token_aud, str):
            token_auds = {token_aud}
        elif isinstance(token_aud, list) and all(isinstance(item, str) for item in token_aud):
            token_auds = set(token_aud)
        else:
            raise InvalidClaimError("JWT 'aud' claim must be a string or list of strings")

        if not (token_auds & expected_auds):
            raise InvalidClaimError("JWT audience mismatch")

    return payload
