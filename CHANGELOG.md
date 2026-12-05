# Changelog

## 0.1.0 - Unreleased

Initial zero-dependency baseline for `auth-crypto`:

- Constant-time comparison, CSPRNG helpers, and prefixed API key generation/hashing (`secrets`)
- Streaming SHA-256 and BLAKE2b byte/file digests (`digest`)
- RFC 5869 HKDF key derivation and domain-separated `Keyring` rotation (`hkdf`)
- `scrypt` (default) and `pbkdf2_sha256` password hashing with PHC strings (`passwords`)
- Timestamped URL-safe HMAC signed tokens (`tokens`)
- `HS256` / `HS384` / `HS512` JWT encode/decode with strict allowlists and claim checks (`jwt`)
- Canonical HMAC-SHA256 webhook signing and replay-window verification with optional HTTP request context binding (`webhooks`)
