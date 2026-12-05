"""Building blocks for the signed Diffie-Hellman handshakes."""

import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from common.encoding import EncodingError, pack_fields


class HandshakeError(Exception):
    """Raised when any handshake check fails."""


def _pss(salt_length: int) -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length)


def dh_public(g: int, p: int, exponent: int) -> int:
    """Return the DH public value pow(g, exponent, p)."""
    if not 1 < exponent < p - 1:
        raise HandshakeError("DH exponent out of range")
    return pow(g, exponent, p)


def check_dh_value(y: int, p: int) -> None:
    """Require 1 < y < p - 1; raise HandshakeError otherwise.

    This rejects 0, 1 and p - 1, the values that would force the shared secret
    into a tiny set. p is a safe prime, so every other value lies in a subgroup
    of order q or 2q, where q = (p - 1) / 2 is prime.
    """
    if not isinstance(y, int) or isinstance(y, bool) or not 1 < y < p - 1:
        raise HandshakeError("DH value out of range")


def sign(private_key: RSAPrivateKey, *fields: bytes) -> bytes:
    """Return an RSA signature (PSS, SHA-256) over pack_fields(*fields)."""
    return private_key.sign(
        pack_fields(*fields), _pss(padding.PSS.DIGEST_LENGTH), hashes.SHA256()
    )


def verify(public_key: RSAPublicKey, signature: bytes, *fields: bytes) -> None:
    """Check a signature made by sign(); raise HandshakeError if invalid."""
    if not isinstance(signature, bytes):
        raise HandshakeError("signature must be bytes")
    try:
        public_key.verify(
            signature, pack_fields(*fields), _pss(padding.PSS.AUTO), hashes.SHA256()
        )
    except (InvalidSignature, EncodingError, ValueError):
        raise HandshakeError("bad signature") from None


def key_confirmation(mac_key: bytes, transcript: bytes) -> bytes:
    """Return HMAC-SHA-256(mac_key, transcript).

    Proves the sender holds the derived key and saw the same transcript. The
    receiver compares it with hmac.compare_digest.
    """
    return hmac.new(mac_key, transcript, hashlib.sha256).digest()
