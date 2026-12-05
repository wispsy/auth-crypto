"""Exception hierarchy for auth_crypto."""


class AuthCryptoError(Exception):
    """Base exception for all auth_crypto failures."""


class InvalidKeyError(AuthCryptoError):
    """Raised when a cryptographic key or secret is missing, empty, or invalid."""


class InvalidTokenError(AuthCryptoError):
    """Raised when a token or signed payload fails structural or claim validation."""


class InvalidSignatureError(InvalidTokenError):
    """Raised when a MAC or signature verification fails."""


class InvalidClaimError(InvalidTokenError):
    """Raised when a token fails claim validation (e.g. iss, aud, or required claims)."""


class ExpiredTokenError(InvalidTokenError):
    """Raised when a token or signed payload has passed its expiration time."""


class NotYetValidError(InvalidTokenError):
    """Raised when a token or signed payload is not valid at the current time."""


class UnsupportedAlgorithmError(AuthCryptoError):
    """Raised when an algorithm is disallowed or unsupported."""


class InvalidAlgorithmError(InvalidTokenError, UnsupportedAlgorithmError):
    """Raised when a token specifies an algorithm disallowed by the verifier."""


class PasswordTooLongError(AuthCryptoError):
    """Raised when a password exceeds the configured maximum byte length."""
