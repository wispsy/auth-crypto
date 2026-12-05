"""Extension protocols for key resolution, signing, and optional ciphers."""

from collections.abc import Callable
from typing import Protocol, runtime_checkable

type KeyResolver = Callable[[str | None], bytes]
"""Resolves an optional key identifier (``kid``) to raw key bytes."""


@runtime_checkable
class Signer(Protocol):
    """Signing and verification interface for pluggable algorithms."""

    alg: str

    def sign(self, data: bytes) -> bytes:
        """Return a detached signature for ``data``."""
        ...

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Return True if ``signature`` is valid for ``data``."""
        ...


@runtime_checkable
class Cipher(Protocol):
    """Authenticated encryption interface for optional cipher backends."""

    alg: str

    def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes:
        """Encrypt ``plaintext`` and bind ``associated_data``."""
        ...

    def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes:
        """Authenticate and decrypt ``ciphertext`` against ``associated_data``."""
        ...
