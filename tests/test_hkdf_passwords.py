"""Tests for HKDF, Keyring, and password hashing."""

import unittest
from unittest.mock import patch

from auth_crypto.errors import (
    InvalidKeyError,
    PasswordTooLongError,
    UnsupportedAlgorithmError,
)
from auth_crypto.hkdf import Keyring, derive_key, hkdf_expand, hkdf_extract
from auth_crypto.passwords import (
    PasswordHasher,
    hash_password,
    password_needs_rehash,
    verify_password,
)


class HKDFTests(unittest.TestCase):
    def test_rfc5869_test_case_1(self) -> None:
        # RFC 5869 Appendix A.1 (SHA-256)
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        expected_prk = bytes.fromhex(
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        )
        expected_okm = bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )
        prk = hkdf_extract(salt, ikm)
        self.assertEqual(prk, expected_prk)
        self.assertEqual(hkdf_expand(prk, info, 42), expected_okm)
        self.assertEqual(derive_key(ikm, info=info, length=42, salt=salt), expected_okm)

    def test_rfc5869_empty_salt_and_info(self) -> None:
        # RFC 5869 Appendix A.3 (zero-length salt & info)
        ikm = bytes.fromhex("0b" * 22)
        expected_prk = bytes.fromhex(
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        )
        expected_okm = bytes.fromhex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        )
        self.assertEqual(hkdf_extract(b"", ikm), expected_prk)
        self.assertEqual(derive_key(ikm, info=b"", length=42), expected_okm)

    def test_hkdf_validation(self) -> None:
        with self.assertRaises(InvalidKeyError):
            hkdf_extract(b"", b"")
        with self.assertRaises(InvalidKeyError):
            hkdf_expand(b"short", b"info", 32)
        with self.assertRaises(UnsupportedAlgorithmError):
            derive_key(b"secret", info="x", digest="md5")
        with self.assertRaises(ValueError):
            derive_key(b"secret", info="x", length=0)
        with self.assertRaises(ValueError):
            derive_key(b"secret", info="x", length=255 * 32 + 1)

    def test_keyring_derivation_rotation_and_immutability(self) -> None:
        raw_keys = {"k1": b"old-master-secret", "k2": b"new-master-secret"}
        ring = Keyring(active_id="k2", keys=raw_keys)
        raw_keys["k2"] = b"mutated"

        self.assertEqual(ring.derive("jwt"), ring.derive("jwt", kid="k2"))
        self.assertNotEqual(ring.derive("jwt"), ring.derive("cookie"))
        self.assertNotEqual(ring.derive("jwt", kid="k1"), ring.derive("jwt", kid="k2"))

        resolver = ring.resolver("jwt")
        self.assertEqual(resolver("k1"), ring.derive("jwt", kid="k1"))
        with self.assertRaises(InvalidKeyError):
            resolver(None)
        with self.assertRaises(InvalidKeyError):
            resolver("missing")

        permissive_resolver = ring.resolver("jwt", allow_missing_kid=True)
        self.assertEqual(permissive_resolver(None), ring.derive("jwt"))

        with self.assertRaises(TypeError):
            ring.keys["k3"] = b"x"  # type: ignore[index]

        rendered = repr(ring)
        self.assertNotIn("old-master-secret", rendered)
        self.assertNotIn("new-master-secret", rendered)

    def test_keyring_validation(self) -> None:
        with self.assertRaises(InvalidKeyError):
            Keyring(active_id="missing", keys={"k1": b"secret"})
        with self.assertRaises(InvalidKeyError):
            Keyring(active_id="k1", keys={"k1": b""})


class PasswordHasherTests(unittest.TestCase):
    def test_default_scrypt_roundtrip_and_needs_rehash(self) -> None:
        encoded = hash_password("correct-horse-battery-staple")
        self.assertTrue(encoded.startswith("$scrypt$n=16384,r=8,p=5$"))
        self.assertTrue(verify_password("correct-horse-battery-staple", encoded))
        self.assertFalse(verify_password("wrong-password", encoded))
        self.assertFalse(password_needs_rehash(encoded))

    def test_scrypt_and_pbkdf2_cross_verification_and_rehash(self) -> None:
        fast_scrypt = PasswordHasher(algorithm="scrypt", n=16, r=1, p=1)
        pbkdf2 = PasswordHasher(algorithm="pbkdf2_sha256", iterations=1000)

        h_scrypt = fast_scrypt.hash(b"byte-password")
        h_pbkdf2 = pbkdf2.hash("text-password")

        self.assertTrue(h_pbkdf2.startswith("$pbkdf2-sha256$i=1000$"))
        # Cross-algorithm verification works transparently
        self.assertTrue(pbkdf2.verify(b"byte-password", h_scrypt))
        self.assertTrue(fast_scrypt.verify("text-password", h_pbkdf2))

        self.assertTrue(pbkdf2.needs_rehash(h_scrypt))
        self.assertTrue(fast_scrypt.needs_rehash(h_pbkdf2))
        self.assertFalse(pbkdf2.needs_rehash(h_pbkdf2))

        upgraded_pbkdf2 = PasswordHasher(algorithm="pbkdf2_sha256", iterations=2000)
        self.assertTrue(upgraded_pbkdf2.needs_rehash(h_pbkdf2))

    def test_password_dos_cap_and_malformed_hashes(self) -> None:
        hasher = PasswordHasher(algorithm="pbkdf2_sha256", iterations=1000, max_password_bytes=16)
        encoded = hasher.hash("short-pw")
        with self.assertRaises(PasswordTooLongError):
            hasher.hash("x" * 17)
        with self.assertRaises(PasswordTooLongError):
            hasher.verify("x" * 17, encoded)

        for bad in (
            "",
            "not-a-phc-hash",
            "$unknown$i=10$c2FsdA$ZGlnZXN0",
            "$scrypt$n=15,r=8,p=1$c2FsdA$ZGlnZXN0",
            "$scrypt$n=1048576,r=64,p=1$c2FsdA$ZGlnZXN0",
            "$scrypt$n=16384,r=8,p=1000000$c2FsdA$ZGlnZXN0",
            "$pbkdf2-sha256$i=0$c2FsdA$ZGlnZXN0",
            "$pbkdf2-sha256$i=999999999$c2FsdA$ZGlnZXN0",
        ):
            self.assertFalse(hasher.verify("short-pw", bad))
            self.assertTrue(hasher.needs_rehash(bad))

    def test_scrypt_memory_accounting_and_verification_bounds(self) -> None:
        # Memory accounting includes p and 256*r overhead, not just 128*N*r.
        with self.assertRaises(ValueError):
            PasswordHasher(n=16384, r=8, p=5, max_scrypt_mem=16 * 1024 * 1024)

        tight = PasswordHasher(n=16, r=1, p=1, max_scrypt_mem=64 * 1024, max_scrypt_work=64)
        valid_small = tight.hash("pw")
        self.assertTrue(tight.verify("pw", valid_small))

        # Abusive p or iterations or dklen in untrusted PHC strings fail fast before KDF execution.
        over_work = "$scrypt$n=16,r=1,p=10$c2FsdHNhbHQ$ZGlnZXN0ZGlnZXN0ZGlnZXN0"
        self.assertFalse(tight.verify("pw", over_work))

        capped_pbkdf2 = PasswordHasher(
            algorithm="pbkdf2_sha256",
            iterations=1000,
            max_pbkdf2_iterations=5000,
            max_dklen=32,
        )
        self.assertFalse(
            capped_pbkdf2.verify("pw", "$pbkdf2-sha256$i=5001$c2FsdHNhbHQ$ZGlnZXN0ZGlnZXN0ZGlnZXN0")
        )
        big_digest = "A" * 88  # 66 raw bytes > max_dklen=32
        self.assertFalse(
            capped_pbkdf2.verify("pw", f"$pbkdf2-sha256$i=1000$c2FsdHNhbHQ${big_digest}")
        )

    def test_password_record_size_boundaries_round_trip(self) -> None:
        for salt_bytes, dklen in ((8, 16), (1024, 128)):
            with self.subTest(salt_bytes=salt_bytes, dklen=dklen):
                hasher = PasswordHasher(algorithm="pbkdf2_sha256", iterations=1000, salt_bytes=salt_bytes, dklen=dklen)
                encoded = hasher.hash("test passphrase")
                self.assertTrue(hasher.verify("test passphrase", encoded))
                self.assertFalse(hasher.needs_rehash(encoded))

        for kwargs in ({"salt_bytes": 7}, {"salt_bytes": 1025}, {"dklen": 15}, {"dklen": 129}):
            with self.subTest(**kwargs):
                with self.assertRaises(ValueError):
                    PasswordHasher(**kwargs)

    def test_password_record_size_validation_precedes_decoding_and_hashing(self) -> None:
        hasher = PasswordHasher(algorithm="pbkdf2_sha256", iterations=1000)
        _, algorithm, params, salt, digest = hasher.hash("test passphrase").split("$")
        invalid_records = (
            f"${algorithm}${params}$YQ${digest}",
            f"${algorithm}${params}${salt}$YQ",
            f"${algorithm}${params}${salt}${'A' * 172}",
        )
        with patch("auth_crypto.passwords.hashlib.pbkdf2_hmac") as kdf:
            for encoded in invalid_records:
                self.assertFalse(hasher.verify("test passphrase", encoded))
                self.assertTrue(hasher.needs_rehash(encoded))
            kdf.assert_not_called()

        oversized_record = f"${algorithm}${params}${salt}${'A' * 2048}"
        with patch("auth_crypto.passwords._phc_b64_decode") as decode:
            self.assertFalse(hasher.verify("test passphrase", oversized_record))
            self.assertTrue(hasher.needs_rehash(oversized_record))
            decode.assert_not_called()


if __name__ == "__main__":
    unittest.main()
