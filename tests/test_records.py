import hashlib
import hmac
import struct

import pytest

from common import records
from common.constants import HEADER_FORMAT, HEADER_LEN, MAX_PAYLOAD_LEN, TAG_LEN, MsgType
from common.records import MAX_EPOCH, MAX_SEQ, RecordError, keystream, open_record, seal

ENC_A2B = bytes([1]) * 32
MAC_A2B = bytes([2]) * 32
ENC_B2A = bytes([3]) * 32
MAC_B2A = bytes([4]) * 32


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def _seal(plaintext=b"hello", msg_type=MsgType.DATA, epoch=0, seq=0):
    return seal(ENC_A2B, MAC_A2B, msg_type, epoch, seq, plaintext)


def _open(record, epoch=0, seq=0):
    return open_record(ENC_A2B, MAC_A2B, record, epoch, seq)


# Keystream


def test_keystream_matches_definition():
    blocks = b"".join(_hmac(ENC_A2B, struct.pack(">IQI", 7, 9, i)) for i in range(3))
    assert keystream(ENC_A2B, 7, 9, 70) == blocks[:70]


@pytest.mark.parametrize("length", [0, 1, 31, 32, 33, 64, MAX_PAYLOAD_LEN])
def test_keystream_length(length):
    assert len(keystream(ENC_A2B, 0, 0, length)) == length


def test_keystream_depends_on_key_epoch_and_seq():
    base = keystream(ENC_A2B, 0, 0, 32)
    assert keystream(ENC_B2A, 0, 0, 32) != base
    assert keystream(ENC_A2B, 1, 0, 32) != base
    assert keystream(ENC_A2B, 0, 1, 32) != base


@pytest.mark.parametrize("length", [-1, MAX_PAYLOAD_LEN + 1])
def test_keystream_rejects_bad_length(length):
    with pytest.raises(RecordError):
        keystream(ENC_A2B, 0, 0, length)


# Sealing and opening


@pytest.mark.parametrize("size", [0, 1, 32, 33, 1000, MAX_PAYLOAD_LEN])
def test_round_trip(size):
    plaintext = bytes(i % 251 for i in range(size))
    assert _open(_seal(plaintext, epoch=3, seq=5), epoch=3, seq=5) == (MsgType.DATA, plaintext)


@pytest.mark.parametrize("msg_type", list(MsgType))
def test_round_trip_every_type(msg_type):
    assert _open(_seal(msg_type=msg_type))[0] is msg_type


def test_round_trip_largest_counters():
    record = _seal(epoch=MAX_EPOCH, seq=MAX_SEQ)
    assert _open(record, epoch=MAX_EPOCH, seq=MAX_SEQ)[1] == b"hello"


def test_wire_format_matches_definition():
    header = struct.pack(">BIQI", MsgType.DATA, 2, 4, 5)
    stream = _hmac(ENC_A2B, struct.pack(">IQI", 2, 4, 0))
    ciphertext = bytes(a ^ b for a, b in zip(b"hello", stream))
    expected = header + ciphertext + _hmac(MAC_A2B, header + ciphertext)
    assert _seal(epoch=2, seq=4) == expected


def test_plaintext_is_not_visible():
    assert b"secret message" not in _seal(b"secret message")


# Rejection


def test_tampered_record_rejected():
    record = _seal()
    for index in range(len(record)):
        tampered = bytearray(record)
        tampered[index] ^= 0x01
        with pytest.raises(RecordError):
            _open(bytes(tampered))


def test_truncated_and_extended_records_rejected():
    record = _seal()
    for bad in [record[:n] for n in range(len(record))] + [record + b"\x00"]:
        with pytest.raises(RecordError):
            _open(bad)


def test_oversized_length_field_rejected():
    header = struct.pack(HEADER_FORMAT, MsgType.DATA, 0, 0, MAX_PAYLOAD_LEN + 1)
    body = header + bytes(MAX_PAYLOAD_LEN + 1)
    with pytest.raises(RecordError, match="length"):
        _open(body + _hmac(MAC_A2B, body))


def test_replayed_seq_rejected():
    record = _seal(seq=0)
    _open(record, seq=0)
    with pytest.raises(RecordError, match="seq"):
        _open(record, seq=1)


def test_reordered_seq_rejected():
    with pytest.raises(RecordError, match="seq"):
        _open(_seal(seq=1), seq=0)


@pytest.mark.parametrize("expected_epoch", [0, 2])
def test_wrong_epoch_rejected(expected_epoch):
    with pytest.raises(RecordError, match="epoch"):
        _open(_seal(epoch=1), epoch=expected_epoch)


def test_wrong_direction_key_rejected():
    with pytest.raises(RecordError, match="tag"):
        open_record(ENC_B2A, MAC_B2A, _seal(), 0, 0)


def test_unknown_type_rejected_despite_valid_tag():
    body = struct.pack(HEADER_FORMAT, 255, 0, 0, 0)
    with pytest.raises(RecordError, match="type"):
        _open(body + _hmac(MAC_A2B, body))


def test_bad_tag_is_rejected_before_decryption(monkeypatch):
    record = _seal()
    forged = record[:-TAG_LEN] + bytes(TAG_LEN)

    def fail(*args):
        pytest.fail("decrypted a record with a bad tag")

    monkeypatch.setattr(records, "keystream", fail)
    with pytest.raises(RecordError, match="tag"):
        _open(forged)


# Invalid arguments


@pytest.mark.parametrize(
    "epoch, seq", [(-1, 0), (MAX_EPOCH + 1, 0), (0, -1), (0, MAX_SEQ + 1)]
)
def test_out_of_range_counters_rejected(epoch, seq):
    with pytest.raises(RecordError):
        _seal(epoch=epoch, seq=seq)
    with pytest.raises(RecordError):
        _open(_seal(), epoch=epoch, seq=seq)


def test_oversized_plaintext_rejected():
    with pytest.raises(RecordError):
        _seal(bytes(MAX_PAYLOAD_LEN + 1))


def test_non_msgtype_rejected():
    with pytest.raises(RecordError):
        _seal(msg_type=32)


def test_non_bytes_rejected():
    with pytest.raises(RecordError):
        _seal("text")
    with pytest.raises(RecordError):
        _open(bytearray(_seal()))


@pytest.mark.parametrize("key", [b"", bytes(31), bytes(33)])
def test_wrong_key_length_rejected(key):
    with pytest.raises(RecordError, match="key"):
        seal(key, MAC_A2B, MsgType.DATA, 0, 0, b"x")
    with pytest.raises(RecordError, match="key"):
        open_record(ENC_A2B, key, _seal(), 0, 0)


def test_header_length_constant():
    assert struct.calcsize(HEADER_FORMAT) == HEADER_LEN
