# Owner: Person A (server side)
"""Record layer used by both the server channel and the peer channel.

Wire format: type || epoch || seq || length || ciphertext || tag
(see API.md). Encrypt-then-MAC with HMAC-SHA-256.
"""

from common.constants import MsgType


class RecordError(Exception):
    """Raised when a record is malformed, forged, replayed or out of order."""


def keystream(enc_key: bytes, epoch: int, seq: int, length: int) -> bytes:
    """Return ``length`` keystream bytes for one record.

    Block i (from 0) is HMAC-SHA-256(enc_key, epoch || seq || i) with epoch as
    u32, seq as u64 and i as u32, all big-endian. Blocks are concatenated and
    truncated to ``length``. A given (enc_key, epoch, seq) must encrypt only one
    record.
    """
    raise NotImplementedError


def seal(
    enc_key: bytes,
    mac_key: bytes,
    msg_type: MsgType,
    epoch: int,
    seq: int,
    plaintext: bytes,
) -> bytes:
    """Encrypt then MAC one record.

    The ciphertext is plaintext XOR keystream. The tag is
    HMAC-SHA-256(mac_key, header || ciphertext). Raises RecordError if the
    plaintext exceeds MAX_PAYLOAD_LEN or a header value is out of range.
    """
    raise NotImplementedError


def open_record(
    enc_key: bytes,
    mac_key: bytes,
    record: bytes,
    expected_epoch: int,
    expected_seq: int,
) -> tuple[MsgType, bytes]:
    """Verify and decrypt one record, returning (msg_type, plaintext).

    The MAC is verified (in constant time) before anything is decrypted. The
    record is rejected if its length is inconsistent, the tag is wrong, the
    epoch or seq differ from the expected values, or the type is unknown.
    Raises RecordError; the caller advances its expected seq only on success.
    """
    raise NotImplementedError
