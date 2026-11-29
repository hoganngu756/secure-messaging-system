# Owner: Person B (peer side + MTD)
"""Key derivation built from HMAC-SHA-256."""

import hashlib
import hmac
from dataclasses import dataclass, field


def kdf(secret: bytes, salt: bytes, label: bytes) -> bytes:
    """Return HMAC(HMAC(salt, secret), label) using SHA-256 (32 bytes).

    The first argument of each HMAC is its key.
    """
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    return hmac.new(prk, label, hashlib.sha256).digest()


@dataclass(frozen=True)
class SessionKeys:
    """Keys for one session. "a" is the initiating side, "b" the responder.

    On the server channel "a" is the client and "b" is the server. Key values
    are left out of repr() so they do not end up in logs.
    """

    enc_a2b: bytes = field(repr=False)
    mac_a2b: bytes = field(repr=False)
    enc_b2a: bytes = field(repr=False)
    mac_b2a: bytes = field(repr=False)
    migration: bytes = field(repr=False)


def derive_session_keys(shared: bytes, sid: bytes, n_a: bytes, n_b: bytes) -> SessionKeys:
    """Derive the five session keys from a DH shared secret.

    Each key is kdf(shared, salt, label) with a distinct label. The salt binds
    sid, n_a and n_b using an unambiguous encoding (pack_fields).
    """
    raise NotImplementedError
