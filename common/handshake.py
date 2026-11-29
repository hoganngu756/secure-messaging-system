# Owner: Person B (peer side + MTD)
"""Building blocks for the signed Diffie-Hellman handshakes."""

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


class HandshakeError(Exception):
    """Raised when any handshake check fails."""


def dh_public(g: int, p: int, exponent: int) -> int:
    """Return the DH public value pow(g, exponent, p)."""
    raise NotImplementedError


def check_dh_value(y: int, p: int) -> None:
    """Require 1 < y < p - 1; raise HandshakeError otherwise."""
    raise NotImplementedError


def sign(private_key: RSAPrivateKey, *fields: bytes) -> bytes:
    """Return an RSA signature (PSS, SHA-256) over pack_fields(*fields)."""
    raise NotImplementedError


def verify(public_key: RSAPublicKey, signature: bytes, *fields: bytes) -> None:
    """Check a signature made by sign(); raise HandshakeError if invalid."""
    raise NotImplementedError


def key_confirmation(mac_key: bytes, transcript: bytes) -> bytes:
    """Return HMAC-SHA-256(mac_key, transcript).

    Proves the sender holds the derived key and saw the same transcript. The
    receiver compares it with hmac.compare_digest.
    """
    raise NotImplementedError
