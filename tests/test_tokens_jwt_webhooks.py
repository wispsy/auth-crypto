"""Tests for TokenSigner, JWT encode/decode, and webhook signing."""

import base64
import json
import time
import unittest
from unittest.mock import patch

from auth_crypto.errors import (
    ExpiredTokenError,
    InvalidAlgorithmError,
    InvalidClaimError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
    NotYetValidError,
    UnsupportedAlgorithmError,
)
from auth_crypto.hkdf import Keyring
from auth_crypto.jwt import decode_jwt, encode_jwt, peek_jwt_header
from auth_crypto.tokens import TokenSigner
from auth_crypto.webhooks import sign_webhook, verify_webhook


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class TokenSignerTests(unittest.TestCase):
    def test_roundtrip_and_domain_separation(self) -> None:
        signer = TokenSigner(b"master-secret", salt="session")
        self.assertNotIn("master-secret", repr(signer))
        other = TokenSigner(b"master-secret", salt="csrf")
        token = signer.dumps({"uid": "usr_123", "roles": ["admin"]})
        self.assertEqual(signer.loads(token, max_age=60), {"uid": "usr_123", "roles": ["admin"]})
        with self.assertRaises(InvalidSignatureError):
            other.loads(token, max_age=60)

    def test_expiration_future_and_tampering(self) -> None:
        signer = TokenSigner(b"master-secret", salt="session")
        with patch("auth_crypto.tokens.time.time", return_value=1_700_000_000):
            token = signer.dumps({"ok": True})

        with patch("auth_crypto.tokens.time.time", return_value=1_700_000_061):
            with self.assertRaises(ExpiredTokenError):
                signer.loads(token, max_age=60)
            self.assertEqual(signer.loads(token, max_age=60, leeway=5), {"ok": True})

        with patch("auth_crypto.tokens.time.time", return_value=1_699_999_900):
            with self.assertRaises(NotYetValidError):
                signer.loads(token, max_age=60)

        p, ts, sig = token.split(".")
        tampered = f"{_b64u(b'{\"ok\":false}')}.{ts}.{sig}"
        with self.assertRaises(InvalidSignatureError):
            signer.loads(tampered)

        with self.assertRaises(InvalidTokenError):
            signer.loads("not-three-parts")

        with self.assertRaises(InvalidKeyError):
            TokenSigner(b"")


class JWTTests(unittest.TestCase):
    def test_pyjwt_hs256_wire_compatibility(self) -> None:
        key = b"jwt-interop-test-key-with-32-bytes"
        claims = {
            "sub": "1",
            "username": "fixture",
            "tok_uuid": "fixture-generation",
            "iat": 1_700_000_000,
            "exp": 1_702_592_000,
        }
        # Generated with PyJWT 2.15.1 using the same key and claims.
        pyjwt_token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxIiwidXNlcm5hbWUiOiJmaXh0dXJlIiwidG9rX3V1aWQiOiJmaXh0dXJlLWdlbmVyYXRpb24iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMjU5MjAwMH0."
            "d6LvBbl2ILnIIPqK0p-pZWwJEDLFy6tMXkj7CQUL0e0"
        )
        self.assertEqual(encode_jwt(claims, key), pyjwt_token)
        with patch("auth_crypto.jwt.time.time", return_value=claims["iat"] + 1):
            decoded = decode_jwt(pyjwt_token, key, require=("sub", "tok_uuid", "iat", "exp"), verify_iat=True)
        self.assertEqual(decoded, claims)

    def test_jwt_json_parser_limits_raise_invalid_token(self) -> None:
        token = encode_jwt({"exp": 1_702_592_000}, b"k" * 32)
        for error in (ValueError("integer limit"), RecursionError("nesting limit")):
            with self.subTest(error=type(error)), patch("auth_crypto.jwt.json.loads", side_effect=error):
                with self.assertRaisesRegex(InvalidTokenError, "Malformed JWT header"):
                    decode_jwt(token, b"k" * 32)

    def test_jwt_encode_decode_and_rotation(self) -> None:
        ring = Keyring(active_id="k2", keys={"k1": b"old-secret", "k2": b"new-secret"})
        now = int(time.time())
        token = encode_jwt(
            {"sub": "usr_123", "exp": now + 300, "iss": "wispsy", "aud": ["api", "web"]},
            ring.derive("jwt", length=48),
            alg="HS384",
            kid=ring.active_id,
        )
        self.assertEqual(peek_jwt_header(token), {"alg": "HS384", "typ": "JWT", "kid": "k2"})
        claims = decode_jwt(
            token,
            ring.resolver("jwt", length=48),
            algorithms=("HS256", "HS384"),
            issuer="wispsy",
            audience="web",
        )
        self.assertEqual(claims["sub"], "usr_123")

        # Retired key k1 still verifies during rotation window
        old_token = encode_jwt(
            {"sub": "usr_1", "exp": now + 60},
            ring.derive("jwt", kid="k1", length=32),
            kid="k1",
        )
        self.assertEqual(decode_jwt(old_token, ring.resolver("jwt"))["sub"], "usr_1")

    def test_jwt_key_length_and_error_boundary(self) -> None:
        now = int(time.time())
        key32 = b"k" * 32
        key48 = b"k" * 48
        key64 = b"k" * 64

        with self.assertRaises(InvalidKeyError):
            encode_jwt({"exp": now + 60}, b"k" * 31, alg="HS256")
        with self.assertRaises(InvalidKeyError):
            encode_jwt({"exp": now + 60}, key32, alg="HS384")
        with self.assertRaises(InvalidKeyError):
            encode_jwt({"exp": now + 60}, key48, alg="HS512")
        with self.assertRaises(InvalidKeyError):
            encode_jwt({"exp": now + 60}, key32, kid="")

        hs256 = encode_jwt({"sub": "1", "exp": now + 60}, key32, alg="HS256", kid="k1")
        with self.assertRaises(InvalidKeyError):
            decode_jwt(hs256, b"short")

        # Unknown/missing kid via KeyResolver stays inside InvalidTokenError boundary
        ring = Keyring(active_id="k1", keys={"k1": key32})
        unknown_kid = encode_jwt({"sub": "1", "exp": now + 60}, key32, kid="forged")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(unknown_kid, ring.resolver("jwt"))

        no_kid = encode_jwt({"sub": "1", "exp": now + 60}, key32)
        with self.assertRaises(InvalidTokenError):
            decode_jwt(no_kid, ring.resolver("jwt"))

        # Short key returned by resolver stays inside InvalidTokenError boundary
        hs512 = encode_jwt({"sub": "1", "exp": now + 60}, key64, alg="HS512", kid="k1")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(hs512, lambda _kid: key32, algorithms=("HS512",))

        # Malformed signature segment must fail before invoking KeyResolver
        called = False

        def failing_resolver(_kid: str | None) -> bytes:
            nonlocal called
            called = True
            return key32

        header_seg, payload_seg, _ = hs256.split(".")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{header_seg}.{payload_seg}.bad===", failing_resolver)
        self.assertFalse(called)

    def test_jwt_rejects_alg_none_disallowed_alg_and_crit(self) -> None:
        now = int(time.time())
        key32 = b"super-secret-key-at-least-32-bytes"
        key64 = b"super-secret-key-" * 4
        none_hdr = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        payload = _b64u(json.dumps({"sub": "1", "exp": now + 60}).encode())
        none_token = f"{none_hdr}.{payload}."
        with self.assertRaises(InvalidTokenError):
            decode_jwt(none_token, key32)
        with self.assertRaises(InvalidAlgorithmError):
            decode_jwt(none_token, key32)

        hs512 = encode_jwt({"sub": "1", "exp": now + 60}, key64, alg="HS512")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(hs512, key64, algorithms=("HS256",))

        for critical in (["exp"], [], None):
            crit_hdr = _b64u(json.dumps({"alg": "HS256", "crit": critical}).encode())
            with self.subTest(critical=critical), self.assertRaisesRegex(InvalidTokenError, "critical header"):
                decode_jwt(f"{crit_hdr}.{payload}.sig", key32)

        with self.assertRaises(UnsupportedAlgorithmError):
            decode_jwt(hs512, key64, algorithms=())

    def test_jwt_claims_validation(self) -> None:
        key = b"super-secret-key-at-least-32-bytes"
        now = 1_700_000_000
        with patch("auth_crypto.jwt.time.time", return_value=now):
            expired = encode_jwt({"exp": now}, key)
            with self.assertRaises(ExpiredTokenError):
                decode_jwt(expired, key)
            self.assertEqual(decode_jwt(expired, key, leeway=1), {"exp": now})

            future = encode_jwt({"exp": now + 100, "nbf": now + 10}, key)
            with self.assertRaises(NotYetValidError):
                decode_jwt(future, key)

            no_exp = encode_jwt({"sub": "1"}, key)
            with self.assertRaises(InvalidClaimError):
                decode_jwt(no_exp, key)
            self.assertEqual(decode_jwt(no_exp, key, require=()), {"sub": "1"})

            bool_exp = encode_jwt({"exp": True}, key)
            with self.assertRaises(InvalidClaimError):
                decode_jwt(bool_exp, key)

            bad_aud = encode_jwt({"exp": now + 60, "aud": "other"}, key)
            with self.assertRaises(InvalidClaimError):
                decode_jwt(bad_aud, key, audience="api")

            for name in ("exp", "nbf", "iat"):
                claims = {"exp": now + 100, name: 10**400}
                with self.subTest(claim=name), self.assertRaisesRegex(InvalidClaimError, name):
                    decode_jwt(encode_jwt(claims, key), key, verify_iat=True)


class WebhookTests(unittest.TestCase):
    def test_sign_verify_rotation_and_replay_window(self) -> None:
        payload = b'{"event":"invoice.paid"}'
        with patch("auth_crypto.webhooks.time.time", return_value=1_700_000_000):
            header = sign_webhook(payload, b"old-secret")
            self.assertTrue(header.startswith("t=1700000000,v1="))

        with patch("auth_crypto.webhooks.time.time", return_value=1_700_000_100):
            self.assertTrue(verify_webhook(payload, header, [b"new-secret", b"old-secret"]))
            self.assertFalse(verify_webhook(payload, header, b"wrong-secret"))
            self.assertFalse(verify_webhook(b'{"event":"tampered"}', header, b"old-secret"))

        with patch("auth_crypto.webhooks.time.time", return_value=1_700_000_400):
            self.assertFalse(verify_webhook(payload, header, b"old-secret", tolerance=300))

    def test_optional_request_context_binding(self) -> None:
        payload = b"body"
        with patch("auth_crypto.webhooks.time.time", return_value=1_700_000_000):
            header = sign_webhook(
                payload,
                b"webhook-secret",
                method="post",
                path="/webhooks/stripe",
            )
            self.assertTrue(
                verify_webhook(
                    payload,
                    header,
                    b"webhook-secret",
                    method="POST",
                    path="/webhooks/stripe",
                )
            )
            self.assertFalse(
                verify_webhook(
                    payload,
                    header,
                    b"webhook-secret",
                    method="PUT",
                    path="/webhooks/stripe",
                )
            )
            self.assertFalse(
                verify_webhook(
                    payload,
                    header,
                    b"webhook-secret",
                    method="POST",
                    path="/webhooks/other",
                )
            )
            self.assertFalse(verify_webhook(payload, header, b"webhook-secret"))

    def test_multi_signature_header_and_malformed_inputs(self) -> None:
        payload = b"hello"
        with patch("auth_crypto.webhooks.time.time", return_value=1_700_000_000):
            sig_header = sign_webhook(payload, b"active")
            sig_val = sig_header.split(",", 1)[1]
            combined = f"t=1700000000,v0=deadbeef,{sig_val},v1={'0'*64}"
            self.assertTrue(verify_webhook(payload, combined, b"active"))
            self.assertFalse(verify_webhook(payload, "t=notanint,v1=" + "0" * 64, b"active"))
            self.assertFalse(verify_webhook(payload, f"t=1²,{sig_val}", b"active"))
            self.assertFalse(verify_webhook(payload, "v1=" + "0" * 64, b"active"))
        with self.assertRaises(InvalidKeyError):
            verify_webhook(payload, sig_header, [])


if __name__ == "__main__":
    unittest.main()
