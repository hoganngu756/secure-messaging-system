"""Record layer used by both the server channel and the peer channel.

Wire format, all integers big-endian:

    type (1) || epoch (4) || seq (8) || length (4) || ciphertext || tag (32)

Encrypt-then-MAC with HMAC-SHA-256 over the header and ciphertext.
Records carry their own length and are sent on a stream without further framing.
"""

import hashlib
import hmac
import socket
import struct
import threading

from common.constants import (
    HEADER_FORMAT,
    HEADER_LEN,
    KEY_LEN,
    MAX_PAYLOAD_LEN,
    TAG_LEN,
    MsgType,
)
from common.framing import recv_exactly

MAX_EPOCH = 2**32 - 1
MAX_SEQ = 2**64 - 1

_BLOCK_INPUT_FORMAT = ">IQI"  # epoch, seq, block index
_BLOCK_LEN = hashlib.sha256().digest_size


class RecordError(Exception):
    """Raised when a record is malformed, forged, replayed or out of order."""


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_LEN:
        raise RecordError(f"key must be {KEY_LEN} bytes")


def _check_counters(epoch: int, seq: int) -> None:
    if not 0 <= epoch <= MAX_EPOCH:
        raise RecordError("epoch out of range")
    if not 0 <= seq <= MAX_SEQ:
        raise RecordError("seq out of range")


def _tag(mac_key: bytes, data: bytes) -> bytes:
    return hmac.new(mac_key, data, hashlib.sha256).digest()


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream, strict=True))


def keystream(enc_key: bytes, epoch: int, seq: int, length: int) -> bytes:
    """Return ``length`` keystream bytes for one record.

    Block i (from 0) is HMAC-SHA-256(enc_key, epoch || seq || i) with epoch as
    u32, seq as u64 and i as u32, all big-endian. Blocks are concatenated and
    truncated to ``length``. A given (enc_key, epoch, seq) must encrypt only one
    record. Raises RecordError if an argument is out of range.
    """
    _check_key(enc_key)
    _check_counters(epoch, seq)
    if not 0 <= length <= MAX_PAYLOAD_LEN:
        raise RecordError("keystream length out of range")
    block_count = (length + _BLOCK_LEN - 1) // _BLOCK_LEN
    blocks = (
        hmac.new(
            enc_key, struct.pack(_BLOCK_INPUT_FORMAT, epoch, seq, i), hashlib.sha256
        ).digest()
        for i in range(block_count)
    )
    return b"".join(blocks)[:length]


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

    The caller must never reuse (epoch, seq) with the same keys.
    """
    _check_key(enc_key)
    _check_key(mac_key)
    _check_counters(epoch, seq)
    if not isinstance(msg_type, MsgType):
        raise RecordError("msg_type must be a MsgType")
    if not isinstance(plaintext, bytes):
        raise RecordError("plaintext must be bytes")
    if len(plaintext) > MAX_PAYLOAD_LEN:
        raise RecordError("plaintext is too long")

    header = struct.pack(HEADER_FORMAT, msg_type, epoch, seq, len(plaintext))
    ciphertext = _xor(plaintext, keystream(enc_key, epoch, seq, len(plaintext)))
    return header + ciphertext + _tag(mac_key, header + ciphertext)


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
    _check_key(enc_key)
    _check_key(mac_key)
    _check_counters(expected_epoch, expected_seq)
    if not isinstance(record, bytes):
        raise RecordError("record must be bytes")
    if len(record) < HEADER_LEN + TAG_LEN:
        raise RecordError("record is too short")

    msg_type, epoch, seq, length = struct.unpack_from(HEADER_FORMAT, record)
    if length > MAX_PAYLOAD_LEN or len(record) != HEADER_LEN + length + TAG_LEN:
        raise RecordError("record length is inconsistent")

    # Nothing else in the header is trusted until the tag has been verified.
    authenticated, tag = record[:-TAG_LEN], record[-TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(mac_key, authenticated)):
        raise RecordError("bad tag")

    if epoch != expected_epoch:
        raise RecordError("unexpected epoch")
    if seq != expected_seq:
        raise RecordError("unexpected seq")
    try:
        msg_type = MsgType(msg_type)
    except ValueError:
        raise RecordError("unknown record type") from None

    ciphertext = authenticated[HEADER_LEN:]
    return msg_type, _xor(ciphertext, keystream(enc_key, epoch, seq, length))


class RecordChannel:
    """Records sent and received over a connected stream socket.

    Each direction has its own (enc_key, mac_key) pair and a sequence number
    starting at 0. One channel covers one epoch. send() and recv() are thread
    safe and may run at the same time.

    After a failure in one direction, further calls in that direction raise
    RecordError, since the stream may be partly read or written. The caller
    should close the socket.
    """

    def __init__(
        self,
        sock: socket.socket,
        send_keys: tuple[bytes, bytes],
        recv_keys: tuple[bytes, bytes],
        epoch: int = 0,
    ) -> None:
        for key in (*send_keys, *recv_keys):
            _check_key(key)
        _check_counters(epoch, 0)
        self.sock = sock
        self.epoch = epoch
        self.send_seq = 0
        self.recv_seq = 0
        self._send_keys = send_keys
        self._recv_keys = recv_keys
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._send_failed = False
        self._recv_failed = False

    def send(self, msg_type: MsgType, payload: bytes) -> None:
        """Seal and send one record.

        Raises RecordError, sending nothing, if the record cannot be sealed, and
        OSError if the socket fails. A sequence number is never used again once
        its record has been sealed, even if sending it fails.
        """
        with self._send_lock:
            if self._send_failed:
                raise RecordError("cannot send after an earlier failure")
            record = seal(*self._send_keys, msg_type, self.epoch, self.send_seq, payload)
            self.send_seq += 1
            try:
                self.sock.sendall(record)
            except BaseException:
                self._send_failed = True
                raise

    def recv(self) -> tuple[MsgType, bytes]:
        """Receive and open the next record, returning (msg_type, payload).

        Raises RecordError if the record is rejected, FramingError if the
        connection closes, and OSError (including TimeoutError) if the socket
        fails. recv_seq advances only on success.
        """
        with self._recv_lock:
            if self._recv_failed:
                raise RecordError("cannot receive after an earlier failure")
            try:
                header = recv_exactly(self.sock, HEADER_LEN)
                length = struct.unpack(HEADER_FORMAT, header)[-1]
                if length > MAX_PAYLOAD_LEN:
                    raise RecordError("record length exceeds the limit")
                record = header + recv_exactly(self.sock, length + TAG_LEN)
                result = open_record(*self._recv_keys, record, self.epoch, self.recv_seq)
            except BaseException:
                self._recv_failed = True
                raise
            self.recv_seq += 1
            return result
