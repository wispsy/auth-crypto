"""Tests for the curated public API surface in auth_crypto."""

import time
import unittest

import auth_crypto


class PublicAPITests(unittest.TestCase):
    def test_all_exports_exist(self) -> None:
        self.assertEqual(auth_crypto.__all__, sorted(auth_crypto.__all__))
        for name in auth_crypto.__all__:
            self.assertTrue(hasattr(auth_crypto, name), f"Missing export: {name}")

    def test_end_to_end_usage_example(self) -> None:
        ring = auth_crypto.Keyring(
            active_id="k2",
            keys={"k1": b"old-master-secret", "k2": b"new-master-secret"},
        )

        token = auth_crypto.encode_jwt(
            {"sub": "usr_123", "exp": int(time.time()) + 300},
            ring.derive("jwt"),
            kid=ring.active_id,
        )
        claims = auth_crypto.decode_jwt(token, ring.resolver("jwt"))
        self.assertEqual(claims["sub"], "usr_123")

        encoded = auth_crypto.hash_password("correct-horse-battery-staple")
        self.assertTrue(auth_crypto.verify_password("correct-horse-battery-staple", encoded))

        cookies = auth_crypto.TokenSigner(ring.derive("cookie"), salt="session")
        cookie_val = cookies.dumps({"uid": "usr_123"})
        self.assertEqual(cookies.loads(cookie_val, max_age=3600), {"uid": "usr_123"})

        wh_secret = ring.derive("webhook")
        header = auth_crypto.sign_webhook(b'{"ok":true}', wh_secret, method="POST", path="/hooks")
        self.assertTrue(
            auth_crypto.verify_webhook(b'{"ok":true}', header, wh_secret, method="POST", path="/hooks")
        )


if __name__ == "__main__":
    unittest.main()
