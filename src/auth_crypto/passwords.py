"""Password hashing using scrypt (default) and PBKDF2-HMAC-SHA256 with PHC strings."""

import base64
import binascii
from dataclasses import dataclass
import hashlib
import secrets
from typing import Literal

from .errors import PasswordTooLongError, UnsupportedAlgorithmError
from .secrets import constant_time_equal

PasswordAlgorithm = Literal["scrypt", "pbkdf2_sha256"]

_PHC_SCRYPT_ID = "scrypt"
_PHC_PBKDF2_ID = "pbkdf2-sha256"


def _phc_b64_encode(data: bytes) -> str:
    return base64.b64encode(data).rstrip(b"=").decode("ascii")


def _phc_b64_decode(segment: str) -> bytes:
    if not segment or not segment.isascii() or "=" in segment or any(c.isspace() for c in segment):
        raise ValueError("Invalid PHC base64 segment")
    pad_len = (-len(segment)) % 4
    if pad_len == 3:
        raise ValueError("Invalid PHC base64 length")
    raw = base64.b64decode(segment + ("=" * pad_len), validate=True)
    if _phc_b64_encode(raw) != segment:
        raise ValueError("Non-canonical PHC base64 segment")
    return raw


def _is_power_of_two(value: int) -> bool:
    return value >= 2 and (value & (value - 1)) == 0


def _scrypt_mem_required(n: int, r: int) -> int:
    return 128 * n * r


def _parse_params(raw_params: str) -> dict[str, int]:
    if not raw_params:
        raise ValueError("Missing PHC parameter section")
    parsed: dict[str, int] = {}
    for item in raw_params.split(","):
        if "=" not in item:
            raise ValueError("Malformed PHC parameter")
        key, val = item.split("=", 1)
        if not key or key in parsed or not val.isdigit():
            raise ValueError("Invalid PHC parameter")
        parsed[key] = int(val)
    return parsed


@dataclass(frozen=True, slots=True)
class _ParsedPHC:
    algorithm: PasswordAlgorithm
    params: dict[str, int]
    salt: bytes
    digest: bytes


def _parse_phc(encoded: str) -> _ParsedPHC:
    if not isinstance(encoded, str) or not encoded.startswith("$"):
        raise ValueError("PHC string must start with '$'")
    parts = encoded.split("$")
    if len(parts) != 5 or parts[0] != "":
        raise ValueError("PHC string must have 4 '$' sections")
    _, algo_id, raw_params, raw_salt, raw_digest = parts
    params = _parse_params(raw_params)
    salt = _phc_b64_decode(raw_salt)
    digest = _phc_b64_decode(raw_digest)
    if not salt or not digest:
        raise ValueError("PHC salt and digest must be non-empty")

    if algo_id == _PHC_SCRYPT_ID:
        if set(params) != {"n", "r", "p"}:
            raise ValueError("Invalid scrypt parameters")
        n, r, p = params["n"], params["r"], params["p"]
        if not _is_power_of_two(n) or r < 1 or p < 1:
            raise ValueError("Invalid scrypt cost values")
        return _ParsedPHC("scrypt", params, salt, digest)

    if algo_id in (_PHC_PBKDF2_ID, "pbkdf2_sha256"):
        if set(params) != {"i"} or params["i"] < 1:
            raise ValueError("Invalid PBKDF2 parameters")
        return _ParsedPHC("pbkdf2_sha256", params, salt, digest)

    raise ValueError(f"Unsupported PHC algorithm: {algo_id!r}")


@dataclass(frozen=True, slots=True)
class PasswordHasher:
    """Configurable password hasher emitting versioned PHC-style strings."""

    algorithm: PasswordAlgorithm = "scrypt"
    # scrypt defaults (OWASP baseline: N=16384, r=8, p=1 -> 16 MiB)
    n: int = 16384
    r: int = 8
    p: int = 1
    # pbkdf2-sha256 fallback (OWASP baseline)
    iterations: int = 600_000
    salt_bytes: int = 16
    dklen: int = 32
    max_password_bytes: int = 1024
    max_scrypt_mem: int = 128 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.algorithm not in ("scrypt", "pbkdf2_sha256"):
            raise UnsupportedAlgorithmError(f"Unsupported password algorithm: {self.algorithm!r}")
        for name, val, minimum in (
            ("r", self.r, 1),
            ("p", self.p, 1),
            ("iterations", self.iterations, 1),
            ("salt_bytes", self.salt_bytes, 8),
            ("dklen", self.dklen, 16),
            ("max_password_bytes", self.max_password_bytes, 1),
            ("max_scrypt_mem", self.max_scrypt_mem, 32 * 1024),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
                raise ValueError(f"{name} must be an integer >= {minimum}")
        if isinstance(self.n, bool) or not isinstance(self.n, int) or not _is_power_of_two(self.n):
            raise ValueError("n must be a power of 2 >= 2")
        if self.algorithm == "scrypt" and _scrypt_mem_required(self.n, self.r) > self.max_scrypt_mem:
            raise ValueError("scrypt memory requirement exceeds max_scrypt_mem")

    def _encode_password(self, password: str | bytes) -> bytes:
        if isinstance(password, str):
            raw = password.encode("utf-8")
        elif isinstance(password, (bytes, bytearray)):
            raw = bytes(password)
        else:
            raise TypeError("password must be str or bytes")
        if len(raw) > self.max_password_bytes:
            raise PasswordTooLongError(
                f"Password length {len(raw)} bytes exceeds max_password_bytes ({self.max_password_bytes})"
            )
        return raw

    def hash(self, password: str | bytes) -> str:
        """Hash ``password`` into a PHC-formatted string."""
        pw_bytes = self._encode_password(password)
        salt = secrets.token_bytes(self.salt_bytes)
        if self.algorithm == "scrypt":
            mem = _scrypt_mem_required(self.n, self.r)
            derived = hashlib.scrypt(
                pw_bytes,
                salt=salt,
                n=self.n,
                r=self.r,
                p=self.p,
                maxmem=max(33_554_432, mem + 1024),
                dklen=self.dklen,
            )
            return f"${_PHC_SCRYPT_ID}$n={self.n},r={self.r},p={self.p}${_phc_b64_encode(salt)}${_phc_b64_encode(derived)}"

        derived = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt, self.iterations, dklen=self.dklen)
        return f"${_PHC_PBKDF2_ID}$i={self.iterations}${_phc_b64_encode(salt)}${_phc_b64_encode(derived)}"

    def verify(self, password: str | bytes, encoded: str) -> bool:
        """Verify ``password`` against a PHC-formatted hash string."""
        pw_bytes = self._encode_password(password)
        try:
            parsed = _parse_phc(encoded)
        except (ValueError, binascii.Error):
            return False

        if parsed.algorithm == "scrypt":
            n = parsed.params["n"]
            r = parsed.params["r"]
            p = parsed.params["p"]
            mem = _scrypt_mem_required(n, r)
            if mem > self.max_scrypt_mem:
                return False
            try:
                candidate = hashlib.scrypt(
                    pw_bytes,
                    salt=parsed.salt,
                    n=n,
                    r=r,
                    p=p,
                    maxmem=max(33_554_432, mem + 1024),
                    dklen=len(parsed.digest),
                )
            except ValueError:
                return False
            return constant_time_equal(candidate, parsed.digest)

        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            pw_bytes,
            parsed.salt,
            parsed.params["i"],
            dklen=len(parsed.digest),
        )
        return constant_time_equal(candidate, parsed.digest)

    def needs_rehash(self, encoded: str) -> bool:
        """Return True if ``encoded`` is malformed or uses outdated parameters."""
        try:
            parsed = _parse_phc(encoded)
        except (ValueError, binascii.Error):
            return True

        if parsed.algorithm != self.algorithm:
            return True
        if len(parsed.salt) < self.salt_bytes or len(parsed.digest) != self.dklen:
            return True
        if self.algorithm == "scrypt":
            return (
                parsed.params["n"] != self.n
                or parsed.params["r"] != self.r
                or parsed.params["p"] != self.p
            )
        return parsed.params["i"] != self.iterations


_DEFAULT_HASHER = PasswordHasher()


def hash_password(password: str | bytes) -> str:
    """Hash ``password`` using the default ``PasswordHasher``."""
    return _DEFAULT_HASHER.hash(password)


def verify_password(password: str | bytes, encoded: str) -> bool:
    """Verify ``password`` against ``encoded`` using the default ``PasswordHasher``."""
    return _DEFAULT_HASHER.verify(password, encoded)


def password_needs_rehash(encoded: str) -> bool:
    """Return True if ``encoded`` should be rehashed by the default ``PasswordHasher``."""
    return _DEFAULT_HASHER.needs_rehash(encoded)
