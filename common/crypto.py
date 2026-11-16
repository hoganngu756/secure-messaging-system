"""Allowed primitives only: RSA signatures, DH, HMAC-SHA-256, PRNG."""
import hashlib
import hmac
import random

# TODO: pick a real RFC 3526 group; placeholder must be replaced.
DH_P = None
DH_G = 2


def H(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def mac(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def kdf(secret: bytes, salt: bytes, label: bytes) -> bytes:
    """KDF(secret, salt, label) = HMAC(HMAC(salt, secret), label)."""
    return mac(mac(salt, secret), label)


class WhitenedRandom:
    """Non-crypto PRNG output mixed through HMAC keyed from the host's private key."""

    def __init__(self, priv_key_bytes: bytes):
        self._key = kdf(priv_key_bytes, b"prng", b"whiten")
        self._rng = random.Random()
        self._ctr = 0

    def bytes(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            self._ctr += 1
            raw = self._rng.getrandbits(256).to_bytes(32, "big")
            out += mac(self._key, self._ctr.to_bytes(8, "big"), raw)
        return out[:n]

    def randint(self, lo: int, hi: int) -> int:
        span = hi - lo
        return lo + int.from_bytes(self.bytes((span.bit_length() + 7) // 8 + 8), "big") % span


def dh_valid(y: int) -> bool:
    return 1 < y < DH_P - 1


def dh_keypair(rng: WhitenedRandom):
    x = rng.randint(2, DH_P - 2)
    return x, pow(DH_G, x, DH_P)


def dh_shared(x: int, peer_y: int) -> bytes:
    if not dh_valid(peer_y):
        raise ValueError("bad DH value")
    s = pow(peer_y, x, DH_P)
    return s.to_bytes((DH_P.bit_length() + 7) // 8, "big")


# --- RSA signatures (sign/verify only) ---
def rsa_sign(priv, msg: bytes) -> bytes:
    raise NotImplementedError("TODO: RSA sign over H(msg)")


def rsa_verify(pub, msg: bytes, sig: bytes) -> bool:
    raise NotImplementedError("TODO: RSA verify")


def load_keys(uid: str):
    raise NotImplementedError("TODO: load keys/<uid>.pub / .priv")
