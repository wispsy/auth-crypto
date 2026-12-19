<table>
  <tr>
    <td valign="middle">
      <img src="https://raw.githubusercontent.com/wispsy/auth-crypto/main/docs/assets/auth-crypto-avatar.png" width="75" alt="auth-crypto mark" />
    </td>
    <td valign="middle">
      <h1>auth-crypto</h1>
      <a href="https://github.com/wispsy/auth-crypto/actions/workflows/checks.yaml"><img src="https://img.shields.io/badge/CI%20%F0%9F%8D%91-private-blue" alt="CI 🍑 | private" /></a>
      <a href="https://pypi.org/project/auth-crypto/"><img src="https://img.shields.io/pypi/v/auth-crypto" alt="pypi | version" /></a>
      <a href="#quickstart"><img src="https://img.shields.io/badge/python-3.14%2B-blue" alt="python | 3.14+" /></a>
    </td>
  </tr>
</table>

Zero-dependency authentication and integrity primitives for Python 3.14+, built solely on the Python standard library (`hashlib`, `hmac`, `secrets`).

## Quickstart

```sh
python -m pip install auth-crypto
```

Or in a compatible [Evok](https://github.com/wispsy/evok) project:

```sh
ev add auth-crypto
ev install
```

```python
import time
import auth_crypto

# Generate example keys. Load persistent keys from your secret store in an app.
old_master_secret = auth_crypto.random_bytes(32)
new_master_secret = auth_crypto.random_bytes(32)

# 1. Single master secret -> purpose-scoped subkeys
ring = auth_crypto.Keyring(
    active_id="k2",
    keys={"k1": old_master_secret, "k2": new_master_secret},
)

# 2. JWT with automatic kid rotation
token = auth_crypto.encode_jwt(
    {"sub": "usr_123", "exp": int(time.time()) + 300},
    ring.derive("jwt"),
    kid=ring.active_id,
)
claims = auth_crypto.decode_jwt(token, ring.resolver("jwt"), algorithms=["HS256"])

# 3. Password hashing (scrypt PHC strings)
encoded = auth_crypto.hash_password("correct-horse-battery-staple")
assert auth_crypto.verify_password("correct-horse-battery-staple", encoded)

# 4. Signed session cookie
cookies = auth_crypto.TokenSigner(ring.derive("cookie"), salt="session")
cookie_val = cookies.dumps({"uid": "usr_123"})
data = cookies.loads(cookie_val, max_age=3600)

# 5. Webhook signing with optional request context binding
webhook_secret = ring.derive("webhook")
header = auth_crypto.sign_webhook(
    b'{"event":"invoice.paid"}',
    webhook_secret,
    method="POST",
    path="/webhooks/billing",
)
assert auth_crypto.verify_webhook(
    b'{"event":"invoice.paid"}',
    header,
    [webhook_secret, ring.derive("webhook", kid="k1")],
    method="POST",
    path="/webhooks/billing",
)
```

## Scope

`auth-crypto` provides low-level, composable primitives for services, CLIs, and web applications without requiring C or Rust extensions:

- **Key derivation (`hkdf`):** RFC 5869 HKDF (`hkdf_extract`, `hkdf_expand`, `derive_key`) and immutable `Keyring` key rotation with purpose separation.
- **Password hashing (`passwords`):** `PasswordHasher` defaulting to `hashlib.scrypt` with `pbkdf2_sha256` support, PHC-formatted strings, password byte-length caps, and `needs_rehash`.
- **JWT (`jwt`):** `HS256`, `HS384`, and `HS512` encode/decode with mandatory `algorithms` allowlists, `kid` key-resolver callbacks, `crit` header rejection, and claim checks (`exp`, `nbf`, `iat`, `iss`, `aud`).
- **Signed tokens (`tokens`):** Compact, timestamped URL-safe HMAC payloads (`TokenSigner`) for session cookies, CSRF tokens, and magic links.
- **Webhook signing (`webhooks`):** Canonical HMAC-SHA256 signing and replay-window verification with rotated-secret support and optional HTTP `method`/`path` context binding.
- **Secrets & digests (`secrets`, `digest`):** Constant-time equality, CSPRNG bytes/tokens, prefixed API keys with SHA-256 storage digests, and streaming file/byte digests (`sha256_hex`, `blake2b_hex`, `file_digest`).
- **Extension protocols (`protocols`):** `Signer`, `Cipher`, and `KeyResolver` protocols for optional higher-level backends.

## Documentation

- [API Reference](https://github.com/wispsy/auth-crypto/blob/main/docs/api.md)
- [Security Reporting](https://github.com/wispsy/auth-crypto/blob/main/SECURITY.md)
- [Changelog](https://github.com/wispsy/auth-crypto/blob/main/CHANGELOG.md)

For local verification and hosted dispatch, see [the CI guide](https://github.com/wispsy/auth-crypto/blob/main/docs/native-toolchain.md).
