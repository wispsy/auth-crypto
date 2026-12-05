"""Timestamped, URL-safe HMAC signed tokens for sessions, CSRF, and links."""

from collections.abc import Callable
from dataclasses import dataclass, field
import hmac
import json
import time
from typing import Any

from ._codec import b64url_decode, b64url_encode, require_non_empty_bytes, resolve_hmac_digest
from .errors import ExpiredTokenError, InvalidSignatureError, InvalidTokenError, NotYetValidError
from .hkdf import derive_key
from .secrets import constant_time_equal


@dataclass(frozen=True, slots=True)
class TokenSigner:
    """Signs and verifies compact, timestamped JSON tokens using HKDF + HMAC."""

    secret: bytes = field(repr=False)
    salt: str = "token"
    digest: str = "sha256"
    _signing_key: bytes = field(init=False, repr=False, compare=False)
    _digest_fn: Callable[[], Any] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        secret_bytes = require_non_empty_bytes(self.secret, name="secret")
        if not isinstance(self.salt, str) or not self.salt:
            raise ValueError("salt must be a non-empty string")
        normalized_digest, factory = resolve_hmac_digest(self.digest)
        object.__setattr__(self, "secret", secret_bytes)
        object.__setattr__(self, "digest", normalized_digest)
        derived = derive_key(
            secret_bytes,
            info=self.salt,
            length=factory().digest_size,
            digest=normalized_digest,
        )
        object.__setattr__(self, "_signing_key", derived)
        object.__setattr__(self, "_digest_fn", factory)

    def dumps(self, payload: Any, *, timestamp: int | None = None) -> str:
        """Serialize ``payload`` to JSON and return ``<payload>.<ts>.<sig>``."""
        ts = int(time.time()) if timestamp is None else timestamp
        if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
            raise ValueError("timestamp must be a non-negative integer")

        try:
            payload_bytes = json.dumps(
                payload,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must be strictly JSON-serializable") from exc

        payload_seg = b64url_encode(payload_bytes)
        ts_seg = b64url_encode(ts.to_bytes(8, "big"))
        signing_input = f"{payload_seg}.{ts_seg}".encode("ascii")
        sig = hmac.new(self._signing_key, signing_input, self._digest_fn).digest()
        return f"{payload_seg}.{ts_seg}.{b64url_encode(sig)}"

    def loads(self, token: str, *, max_age: int | None = None, leeway: int = 0) -> Any:
        """Verify ``token`` signature and optional age, then return the decoded payload."""
        if max_age is not None and (isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0):
            raise ValueError("max_age must be a non-negative integer or None")
        if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
            raise ValueError("leeway must be a non-negative integer")
        if not isinstance(token, str) or not token.isascii():
            raise InvalidTokenError("Malformed token")

        parts = token.split(".")
        if len(parts) != 3:
            raise InvalidTokenError("Token must have 3 dot-separated segments")
        payload_seg, ts_seg, sig_seg = parts

        sig = b64url_decode(sig_seg)
        signing_input = f"{payload_seg}.{ts_seg}".encode("ascii")
        expected_sig = hmac.new(self._signing_key, signing_input, self._digest_fn).digest()
        if not constant_time_equal(sig, expected_sig):
            raise InvalidSignatureError("Token signature verification failed")

        ts_bytes = b64url_decode(ts_seg)
        if len(ts_bytes) != 8:
            raise InvalidTokenError("Malformed token timestamp")
        ts = int.from_bytes(ts_bytes, "big")

        if max_age is not None:
            now = int(time.time())
            if ts > now + leeway:
                raise NotYetValidError("Token timestamp is in the future")
            if now - ts > max_age + leeway:
                raise ExpiredTokenError("Token has expired")

        payload_bytes = b64url_decode(payload_seg)
        try:
            return json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidTokenError("Malformed token payload") from exc
