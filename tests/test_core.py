"""Tests for errors, protocols, secrets, and digest helpers."""

import hashlib
from pathlib import Path
import tempfile
import unittest

from auth_crypto.digest import blake2b_hex, file_digest, sha256_hex
from auth_crypto.errors import (
    AuthCryptoError,
    ExpiredTokenError,
    InvalidAlgorithmError,
    InvalidClaimError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
    NotYetValidError,
    PasswordTooLongError,
    UnsupportedAlgorithmError,
)
from auth_crypto.protocols import Cipher, KeyResolver, Signer
from auth_crypto.secrets import (
    constant_time_equal,
    generate_api_key,
    hash_api_key,
    random_bytes,
    random_token,
)


class ErrorsTests(unittest.TestCase):
    def test_exception_hierarchy(self) -> None:
        self.assertTrue(issubclass(InvalidKeyError, AuthCryptoError))
        self.assertTrue(issubclass(InvalidTokenError, AuthCryptoError))
        self.assertTrue(issubclass(InvalidSignatureError, InvalidTokenError))
        self.assertTrue(issubclass(InvalidClaimError, InvalidTokenError))
        self.assertTrue(issubclass(ExpiredTokenError, InvalidTokenError))
        self.assertTrue(issubclass(NotYetValidError, InvalidTokenError))
        self.assertTrue(issubclass(UnsupportedAlgorithmError, AuthCryptoError))
        self.assertTrue(issubclass(InvalidAlgorithmError, InvalidTokenError))
        self.assertTrue(issubclass(InvalidAlgorithmError, UnsupportedAlgorithmError))
        self.assertTrue(issubclass(PasswordTooLongError, AuthCryptoError))


class ProtocolsTests(unittest.TestCase):
    def test_runtime_checkable_protocols(self) -> None:
        class DummySigner:
            alg = "ED25519"

            def sign(self, data: bytes) -> bytes:
                return data

            def verify(self, data: bytes, signature: bytes) -> bool:
                return data == signature

        class DummyCipher:
            alg = "AES256-GCM"

            def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes:
                return plaintext

            def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes:
                return ciphertext

        self.assertIsInstance(DummySigner(), Signer)
        self.assertIsInstance(DummyCipher(), Cipher)
        resolver: KeyResolver = lambda kid: b"secret"  # noqa: E731
        self.assertEqual(resolver("k1"), b"secret")


class SecretsTests(unittest.TestCase):
    def test_constant_time_equal_bytes_and_unicode_str(self) -> None:
        self.assertTrue(constant_time_equal(b"abc", b"abc"))
        self.assertFalse(constant_time_equal(b"abc", b"abd"))
        self.assertTrue(constant_time_equal("café", "café"))
        self.assertFalse(constant_time_equal("café", "cafe"))
        with self.assertRaises(TypeError):
            constant_time_equal("abc", b"abc")  # type: ignore[arg-type]

    def test_random_helpers(self) -> None:
        raw = random_bytes(16)
        self.assertIsInstance(raw, bytes)
        self.assertEqual(len(raw), 16)
        self.assertNotEqual(random_bytes(32), random_bytes(32))

        token = random_token(24)
        self.assertIsInstance(token, str)
        self.assertGreaterEqual(len(token), 24)

        for bad in (0, -1, True):
            with self.assertRaises(ValueError):
                random_bytes(bad)
            with self.assertRaises(ValueError):
                random_token(bad)

    def test_api_key_generation_and_hashing(self) -> None:
        key, digest = generate_api_key("wsp_live")
        self.assertTrue(key.startswith("wsp_live_"))
        self.assertEqual(digest, hash_api_key(key))
        self.assertEqual(len(digest), 64)

        for bad_prefix in ("", "bad prefix", "café"):
            with self.assertRaises(ValueError):
                generate_api_key(bad_prefix)
        with self.assertRaises(ValueError):
            generate_api_key("wsp", n_bytes=8)
        with self.assertRaises(ValueError):
            hash_api_key("")


class DigestTests(unittest.TestCase):
    def test_byte_digests(self) -> None:
        data = b"hello auth-crypto"
        self.assertEqual(sha256_hex(data), hashlib.sha256(data).hexdigest())
        self.assertEqual(blake2b_hex(data), hashlib.blake2b(data, digest_size=32).hexdigest())
        self.assertEqual(blake2b_hex(data, digest_size=16), hashlib.blake2b(data, digest_size=16).hexdigest())
        for bad_size in (0, 65, True):
            with self.assertRaises(ValueError):
                blake2b_hex(data, digest_size=bad_size)

    def test_file_digest(self) -> None:
        payload = b"streaming-payload-" * 5000
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "artifact.bin"
            path.write_bytes(payload)
            self.assertEqual(file_digest(path), hashlib.sha256(payload).hexdigest())
            self.assertEqual(file_digest(str(path), algorithm="BLAKE2B"), hashlib.blake2b(payload).hexdigest())
            with self.assertRaises(UnsupportedAlgorithmError):
                file_digest(path, algorithm="md5")


if __name__ == "__main__":
    unittest.main()
