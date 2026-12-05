"""Smoke check executed against an isolated installed distribution."""

import time
import auth_crypto

ring = auth_crypto.Keyring(active_id="k1", keys={"k1": b"smoke-test-master-secret"})
token = auth_crypto.encode_jwt({"sub": "smoke", "exp": int(time.time()) + 60}, ring.derive("jwt"), kid="k1")
assert auth_crypto.decode_jwt(token, ring.resolver("jwt"))["sub"] == "smoke"

hashed = auth_crypto.hash_password("smoke-password")
assert auth_crypto.verify_password("smoke-password", hashed)

signer = auth_crypto.TokenSigner(ring.derive("cookie"), salt="session")
assert signer.loads(signer.dumps({"ok": True}), max_age=60) == {"ok": True}

hdr = auth_crypto.sign_webhook(b"{}", ring.derive("webhook"), method="POST", path="/hook")
assert auth_crypto.verify_webhook(b"{}", hdr, ring.derive("webhook"), method="POST", path="/hook")
print("Smoke check passed")
