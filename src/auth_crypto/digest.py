"""Streaming SHA-256 and BLAKE2b byte and file digest helpers."""

import hashlib
from pathlib import Path

from .errors import UnsupportedAlgorithmError

_ALLOWED_FILE_DIGESTS = frozenset({"sha256", "sha384", "sha512", "blake2b", "blake2s"})


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def blake2b_hex(data: bytes, *, digest_size: int = 32) -> str:
    """Return the lowercase hexadecimal BLAKE2b digest of ``data``."""
    if isinstance(digest_size, bool) or not isinstance(digest_size, int) or not (1 <= digest_size <= 64):
        raise ValueError("digest_size must be an integer between 1 and 64")
    return hashlib.blake2b(data, digest_size=digest_size).hexdigest()


def file_digest(path: str | Path, *, algorithm: str = "sha256") -> str:
    """Stream ``path`` and return its lowercase hexadecimal digest."""
    if not isinstance(algorithm, str):
        raise UnsupportedAlgorithmError(f"Unsupported digest algorithm: {algorithm!r}")
    normalized = algorithm.lower()
    if normalized not in _ALLOWED_FILE_DIGESTS:
        raise UnsupportedAlgorithmError(f"Unsupported digest algorithm: {algorithm!r}")
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, normalized).hexdigest()
