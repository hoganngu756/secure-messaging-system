# Owner: Person B (peer side + MTD)
import hashlib
import hmac

from common.kdf import kdf


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def test_kdf_matches_definition():
    secret, salt, label = b"shared secret", b"salt", b"label"
    assert kdf(secret, salt, label) == _hmac(_hmac(salt, secret), label)


def test_different_labels_give_different_keys():
    assert kdf(b"secret", b"salt", b"enc a2b") != kdf(b"secret", b"salt", b"mac a2b")
