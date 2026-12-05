"""Random values: PRNG output mixed through HMAC.

The project forbids a CSPRNG, so the only source of randomness is Python's
standard ``random`` module (Mersenne Twister), seeded from the clock and the
process ID. That generator is predictable once enough of its output is seen,
so its output never leaves the host directly. Each value is instead

    HMAC-SHA-256(K_local, prng_output || counter || time_ns || block)

where K_local is derived from the host's RSA private key. Hosts are assumed
uncompromised, so an attacker who could predict the PRNG still cannot compute
the result without K_local. The counter and timestamp keep values distinct
across calls and restarts.
"""

import hashlib
import hmac
import os
import random
import struct
import threading
import time

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common.constants import NONCE_LEN, SID_LEN
from common.encoding import pack_fields

_LOCAL_KEY_LABEL = b"local-prng-key"
_PRNG_BYTES = 32
_BLOCK_LEN = hashlib.sha256().digest_size
DH_EXPONENT_LEN = 40
"""Bytes in a DH exponent (320 bits, above twice the 112-bit group strength)."""

_lock = threading.Lock()
_generator = random.Random(time.time_ns() ^ (os.getpid() << 32))
_counter = 0


def _local_key(host_key: RSAPrivateKey) -> bytes:
    """Return K_local = SHA-256(label || d) for ``host_key``."""
    d = host_key.private_numbers().d
    secret = d.to_bytes((d.bit_length() + 7) // 8, "big")
    return hashlib.sha256(pack_fields(_LOCAL_KEY_LABEL, secret)).digest()


def whitened_bytes(n: int, host_key: RSAPrivateKey) -> bytes:
    """Return ``n`` random bytes.

    Fresh PRNG output is passed through HMAC-SHA-256 keyed with a value derived
    from ``host_key``, in as many blocks as needed.
    """
    if not isinstance(n, int) or n < 0:
        raise ValueError("n must be a non-negative integer")
    global _counter
    key = _local_key(host_key)
    with _lock:
        raw = _generator.getrandbits(8 * _PRNG_BYTES).to_bytes(_PRNG_BYTES, "big")
        _counter += 1
        counter = _counter
    stamp = struct.pack(">QQ", counter, time.time_ns())
    blocks = (
        hmac.new(key, raw + stamp + struct.pack(">I", i), hashlib.sha256).digest()
        for i in range((n + _BLOCK_LEN - 1) // _BLOCK_LEN)
    )
    return b"".join(blocks)[:n]


def new_nonce(host_key: RSAPrivateKey) -> bytes:
    """Return a fresh 128-bit nonce."""
    return whitened_bytes(NONCE_LEN, host_key)


def new_sid(host_key: RSAPrivateKey) -> bytes:
    """Return a fresh 128-bit session identifier."""
    return whitened_bytes(SID_LEN, host_key)


def new_dh_exponent(p: int, host_key: RSAPrivateKey) -> int:
    """Return a fresh secret DH exponent x with 1 < x < p - 1."""
    while True:
        x = int.from_bytes(whitened_bytes(DH_EXPONENT_LEN, host_key), "big") % (p - 1)
        if 1 < x < p - 1:
            return x
