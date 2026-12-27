"""QuantShield cryptographic adapter errors."""


class CryptoError(Exception):
    """Base error for all QuantumGuard cryptography operations."""


class AlgorithmUnavailable(CryptoError):
    """Raised when the configured library does not provide an algorithm.

    QuantShield never silently substitutes an algorithm. If a capability is not
    available in the installed library the operation fails loudly so that policy
    can decide what to do (fail closed by default).
    """


class KeyNotFound(CryptoError):
    """Raised when a referenced key identifier is unknown or not usable."""


class KeyStateError(CryptoError):
    """Raised when a key cannot be used in its current lifecycle state."""


class DecryptionError(CryptoError):
    """Raised when authenticated decryption fails (bad key, tag, nonce or AAD)."""


class SignatureVerificationError(CryptoError):
    """Raised when a signature does not verify for the supplied message."""


class KeyEstablishmentError(CryptoError):
    """Raised when a KEM encapsulation/decapsulation or hybrid operation fails."""
