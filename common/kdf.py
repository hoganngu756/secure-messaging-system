"""Key derivation built from HMAC-SHA-256."""

import hashlib
import hmac
from dataclasses import dataclass, field

from common.encoding import pack_fields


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

    Each key is kdf(shared, salt, label) with a distinct label. The salt is
    SHA-256(pack_fields(sid, n_a, n_b)), which binds the keys to this session
    and to both nonces. At login sid is b"".
    """
    salt = hashlib.sha256(pack_fields(sid, n_a, n_b)).digest()
    return SessionKeys(*(kdf(shared, salt, label) for label in SESSION_KEY_LABELS))


SESSION_KEY_LABELS = (b"enc a2b", b"mac a2b", b"enc b2a", b"mac b2a", b"migration")
"""KDF labels, in SessionKeys field order."""


def ratchet(migration_key: bytes, epoch: int, n_1: bytes, n_2: bytes) -> bytes:
    """Return the secret for ``epoch``: HMAC(migration_key, "ratchet" || epoch || n_1 || n_2).

    Used on migration: the next epoch's SessionKeys are
    derive_session_keys(ratchet(...), sid, n_1, n_2). HMAC is one-way, so the
    keys of one epoch do not reveal those of an earlier one.
    """
    message = pack_fields(b"ratchet", epoch.to_bytes(4, "big"), n_1, n_2)
    return hmac.new(migration_key, message, hashlib.sha256).digest()
