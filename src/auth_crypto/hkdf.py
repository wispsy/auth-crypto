"""RFC 5869 HKDF key derivation and purpose-scoped Keyring."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import hmac
from types import MappingProxyType

from ._codec import require_non_empty_bytes, resolve_hmac_digest
from .errors import InvalidKeyError
from .protocols import KeyResolver


def hkdf_extract(salt: bytes, ikm: bytes, *, digest: str = "sha256") -> bytes:
    """RFC 5869 HKDF-Extract: derive a pseudorandom key (PRK) from ``ikm``."""
    _, factory = resolve_hmac_digest(digest)
    ikm_bytes = require_non_empty_bytes(ikm, name="ikm")
    if not isinstance(salt, (bytes, bytearray)):
        raise InvalidKeyError("salt must be bytes")
    actual_salt = bytes(salt) if salt else b"\x00" * factory().digest_size
    return hmac.new(actual_salt, ikm_bytes, factory).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, *, digest: str = "sha256") -> bytes:
    """RFC 5869 HKDF-Expand: expand ``prk`` into ``length`` output bytes."""
    _, factory = resolve_hmac_digest(digest)
    hash_len = factory().digest_size
    prk_bytes = require_non_empty_bytes(prk, name="prk")
    if len(prk_bytes) < hash_len:
        raise InvalidKeyError(f"prk must be at least {hash_len} bytes for {digest}")
    if isinstance(length, bool) or not isinstance(length, int) or not (1 <= length <= 255 * hash_len):
        raise ValueError(f"length must be between 1 and {255 * hash_len}")
    if not isinstance(info, (bytes, bytearray)):
        raise TypeError("info must be bytes")
    info_bytes = bytes(info)

    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk_bytes, previous + info_bytes + bytes((counter,)), factory).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def derive_key(
    ikm: bytes,
    *,
    info: str | bytes,
    length: int = 32,
    salt: bytes = b"",
    digest: str = "sha256",
) -> bytes:
    """Run HKDF-Extract + HKDF-Expand to derive a domain-separated subkey."""
    if isinstance(info, str):
        info_bytes = info.encode("utf-8")
    elif isinstance(info, (bytes, bytearray)):
        info_bytes = bytes(info)
    else:
        raise TypeError("info must be str or bytes")
    prk = hkdf_extract(salt, ikm, digest=digest)
    return hkdf_expand(prk, info_bytes, length, digest=digest)


@dataclass(frozen=True, slots=True)
class Keyring:
    """Manages an active master secret alongside retired keys for rotation."""

    active_id: str
    keys: Mapping[str, bytes] = field(repr=False)
    digest: str = "sha256"

    def __post_init__(self) -> None:
        normalized_digest, _ = resolve_hmac_digest(self.digest)
        object.__setattr__(self, "digest", normalized_digest)

        if not isinstance(self.active_id, str) or not self.active_id:
            raise InvalidKeyError("active_id must be a non-empty string")
        if not isinstance(self.keys, Mapping) or not self.keys:
            raise InvalidKeyError("keys must be a non-empty mapping")

        frozen_keys: dict[str, bytes] = {}
        for kid, secret in self.keys.items():
            if not isinstance(kid, str) or not kid:
                raise InvalidKeyError("All key IDs in keys must be non-empty strings")
            frozen_keys[kid] = require_non_empty_bytes(secret, name=f"keys[{kid!r}]")

        if self.active_id not in frozen_keys:
            raise InvalidKeyError(f"active_id {self.active_id!r} is not present in keys")
        object.__setattr__(self, "keys", MappingProxyType(frozen_keys))

    def derive(self, purpose: str, *, kid: str | None = None, length: int = 32) -> bytes:
        """Derive a purpose-scoped subkey for ``kid`` (defaults to ``active_id``)."""
        if not isinstance(purpose, str) or not purpose:
            raise ValueError("purpose must be a non-empty string")
        target_kid = self.active_id if kid is None else kid
        if not isinstance(target_kid, str) or not target_kid:
            raise InvalidKeyError("kid must be a non-empty string")
        secret = self.keys.get(target_kid)
        if secret is None:
            raise InvalidKeyError(f"Unknown key ID: {target_kid!r}")
        return derive_key(secret, info=purpose, length=length, digest=self.digest)

    def resolver(
        self,
        purpose: str,
        *,
        length: int = 32,
        allow_missing_kid: bool = False,
    ) -> KeyResolver:
        """Return a ``KeyResolver`` callback for JWT/token verification."""
        if not isinstance(purpose, str) or not purpose:
            raise ValueError("purpose must be a non-empty string")
        # Validate length up front against the keyring digest.
        self.derive(purpose, length=length)

        def _resolve(kid: str | None) -> bytes:
            if kid is None:
                if not allow_missing_kid:
                    raise InvalidKeyError("Token is missing 'kid' header")
                return self.derive(purpose, kid=self.active_id, length=length)
            return self.derive(purpose, kid=kid, length=length)

        return _resolve
