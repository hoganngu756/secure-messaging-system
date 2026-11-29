# Owner: Person B (peer side + MTD)
"""Random values: PRNG output mixed through HMAC.

The HMAC key is derived from the host's RSA private key, so a weak or observed
PRNG alone does not reveal the output.
"""

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


def whitened_bytes(n: int, host_key: RSAPrivateKey) -> bytes:
    """Return ``n`` random bytes.

    Fresh PRNG output is passed through HMAC-SHA-256 keyed with a value derived
    from ``host_key``, in as many blocks as needed.
    """
    raise NotImplementedError


def new_nonce(host_key: RSAPrivateKey) -> bytes:
    """Return a fresh 128-bit nonce."""
    raise NotImplementedError


def new_sid(host_key: RSAPrivateKey) -> bytes:
    """Return a fresh 128-bit session identifier."""
    raise NotImplementedError


def new_dh_exponent(p: int, host_key: RSAPrivateKey) -> int:
    """Return a fresh secret DH exponent x with 1 < x < p - 1."""
    raise NotImplementedError
