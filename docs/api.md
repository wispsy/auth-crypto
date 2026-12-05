# API Reference

All public symbols are re-exported from the top-level `auth_crypto` package.

## Exceptions (`auth_crypto.errors`)

- `AuthCryptoError` — base exception for all `auth_crypto` failures.
- `InvalidKeyError(AuthCryptoError)` — missing, empty, unknown, or wrong-typed key material.
- `InvalidTokenError(AuthCryptoError)` — malformed token structure, encoding, or headers.
- `InvalidSignatureError(InvalidTokenError)` — constant-time MAC/signature verification failed.
- `InvalidClaimError(InvalidTokenError)` — missing required claim or invalid `iss` / `aud` / numeric time claim.
- `ExpiredTokenError(InvalidTokenError)` — token `exp` or `max_age` exceeded.
- `NotYetValidError(InvalidTokenError)` — token `nbf` or timestamp is in the future beyond leeway.
- `UnsupportedAlgorithmError(AuthCryptoError)` — disallowed or unrecognized algorithm.
- `InvalidAlgorithmError(InvalidTokenError, UnsupportedAlgorithmError)` — token header specifies an algorithm disallowed by the verifier.
- `PasswordTooLongError(AuthCryptoError)` — password exceeds `PasswordHasher.max_password_bytes`.

## Key Derivation & Rotation (`auth_crypto.hkdf`)

- `hkdf_extract(salt: bytes, ikm: bytes, *, digest: str = "sha256") -> bytes`
- `hkdf_expand(prk: bytes, info: bytes, length: int, *, digest: str = "sha256") -> bytes`
- `derive_key(ikm: bytes, *, info: str | bytes, length: int = 32, salt: bytes = b"", digest: str = "sha256") -> bytes`
- `Keyring(active_id: str, keys: Mapping[str, bytes], digest: str = "sha256")`
  - `.derive(purpose: str, *, kid: str | None = None, length: int = 32) -> bytes`
  - `.resolver(purpose: str, *, length: int = 32, allow_missing_kid: bool = False) -> KeyResolver`

## Password Hashing (`auth_crypto.passwords`)

- `PasswordHasher(algorithm="scrypt", n=16384, r=8, p=5, iterations=600_000, salt_bytes=16, dklen=32, max_password_bytes=1024, max_scrypt_mem=142_606_336, max_scrypt_work=2_097_152, max_pbkdf2_iterations=5_000_000, max_dklen=128)`
  - `.hash(password: str | bytes) -> str`
  - `.verify(password: str | bytes, encoded: str) -> bool`
  - `.needs_rehash(encoded: str) -> bool`
- Password records support salts from 8 to 1024 bytes and digests from 16 bytes up to `max_dklen`. Verification rejects records outside these limits before running the KDF.
- Convenience wrappers using default `PasswordHasher()`:
  - `hash_password(password: str | bytes) -> str`
  - `verify_password(password: str | bytes, encoded: str) -> bool`
  - `password_needs_rehash(encoded: str) -> bool`

## JWT (`auth_crypto.jwt`)

- `encode_jwt(payload, key, *, alg="HS256", kid=None, headers=None) -> str`
- `decode_jwt(token, key, *, algorithms=("HS256",), leeway=0, issuer=None, audience=None, require=("exp",), verify_exp=True, verify_nbf=True, verify_iat=False) -> dict[str, Any]`
- `peek_jwt_header(token: str) -> dict[str, Any]`

`decode_jwt` rejects JWTs containing a `crit` header. Malformed JWTs, including invalid time claims, raise `InvalidTokenError` or one of its subclasses.

## Signed Tokens (`auth_crypto.tokens`)

- `TokenSigner(secret: bytes, salt: str = "token", digest: str = "sha256")`
  - `.dumps(payload: Any, *, timestamp: int | None = None) -> str`
  - `.loads(token: str, *, max_age: int | None = None, leeway: int = 0) -> Any`

## Webhooks (`auth_crypto.webhooks`)

- `sign_webhook(payload: bytes, secret: bytes, *, timestamp: int | None = None, version: str = "v1", method: str | None = None, path: str | None = None) -> str`
- `verify_webhook(payload: bytes, header: str, secret: bytes | Sequence[bytes], *, tolerance: int = 300, version: str = "v1", method: str | None = None, path: str | None = None, future_leeway: int = 60) -> bool`

`verify_webhook` returns `False` for malformed signature headers, including invalid timestamps.

When `method` and/or `path` are omitted, the canonical input is `f"{timestamp}.".encode("ascii") + payload`. When either is provided, a length-prefixed request context prefix is bound before `payload`.

## Secrets & Digests (`auth_crypto.secrets`, `auth_crypto.digest`)

- `constant_time_equal(a: str | bytes, b: str | bytes) -> bool`
- `random_bytes(n: int = 32) -> bytes`
- `random_token(n_bytes: int = 32) -> str`
- `generate_api_key(prefix: str = "wsp", *, n_bytes: int = 32) -> tuple[str, str]`
- `hash_api_key(key: str) -> str`
- `sha256_hex(data: bytes) -> str`
- `blake2b_hex(data: bytes, *, digest_size: int = 32) -> str`
- `file_digest(path: str | Path, *, algorithm: str = "sha256") -> str`
