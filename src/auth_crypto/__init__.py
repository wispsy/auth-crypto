"""Zero-dependency authentication and integrity primitives for Python."""

from .digest import blake2b_hex, file_digest, sha256_hex
from .errors import (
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
from .hkdf import Keyring, derive_key, hkdf_expand, hkdf_extract
from .jwt import JWTAlg, decode_jwt, encode_jwt, peek_jwt_header
from .passwords import (
    PasswordAlgorithm,
    PasswordHasher,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from .protocols import Cipher, KeyResolver, Signer
from .secrets import (
    constant_time_equal,
    generate_api_key,
    hash_api_key,
    random_bytes,
    random_token,
)
from .tokens import TokenSigner
from .webhooks import sign_webhook, verify_webhook

__version__ = "0.1.1"

__all__ = [
    "AuthCryptoError",
    "Cipher",
    "ExpiredTokenError",
    "InvalidAlgorithmError",
    "InvalidClaimError",
    "InvalidKeyError",
    "InvalidSignatureError",
    "InvalidTokenError",
    "JWTAlg",
    "KeyResolver",
    "Keyring",
    "NotYetValidError",
    "PasswordAlgorithm",
    "PasswordHasher",
    "PasswordTooLongError",
    "Signer",
    "TokenSigner",
    "UnsupportedAlgorithmError",
    "__version__",
    "blake2b_hex",
    "constant_time_equal",
    "decode_jwt",
    "derive_key",
    "encode_jwt",
    "file_digest",
    "generate_api_key",
    "hash_api_key",
    "hash_password",
    "hkdf_expand",
    "hkdf_extract",
    "password_needs_rehash",
    "peek_jwt_header",
    "random_bytes",
    "random_token",
    "sha256_hex",
    "sign_webhook",
    "verify_password",
    "verify_webhook",
]
