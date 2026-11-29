import hashlib
import hmac
import socket
import struct
import threading
import time

import pytest

from common import records
from common.constants import HEADER_FORMAT, HEADER_LEN, MAX_PAYLOAD_LEN, TAG_LEN, MsgType
from common.framing import FramingError, recv_exactly
from common.records import (
    MAX_EPOCH,
    MAX_SEQ,
    RecordChannel,
    RecordError,
    keystream,
    open_record,
    seal,
)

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


# Record channel


A2B = (ENC_A2B, MAC_A2B)
B2A = (ENC_B2A, MAC_B2A)


@pytest.fixture
def socks():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    with a, b:
        yield a, b


@pytest.fixture
def channels(socks):
    a, b = socks
    return RecordChannel(a, A2B, B2A), RecordChannel(b, B2A, A2B)


class ByteStream:
    """A socket stand-in that stores sent bytes and returns them in small pieces."""

    def __init__(self, data=b"", piece=7):
        self.data = bytearray(data)
        self.piece = piece

    def sendall(self, data):
        for start in range(0, len(data), self.piece):
            self.data += data[start : start + self.piece]
            time.sleep(0)  # let another thread run mid-record

    def recv(self, n):
        chunk = bytes(self.data[: min(n, self.piece)])
        del self.data[: len(chunk)]
        return chunk


def receiver(stream, epoch=0):
    return RecordChannel(stream, B2A, A2B, epoch)


def test_channel_round_trip_in_both_directions(channels):
    a, b = channels
    for index in range(3):
        payload = f"message {index}".encode()
        a.send(MsgType.DATA, payload)
        assert b.recv() == (MsgType.DATA, payload)
    b.send(MsgType.CLOSE, b"")
    assert a.recv() == (MsgType.CLOSE, b"")
    assert (a.send_seq, a.recv_seq, b.send_seq, b.recv_seq) == (3, 1, 1, 3)


def test_channel_separates_back_to_back_records(channels):
    a, b = channels
    for payload in (b"one", b"", b"three"):
        a.send(MsgType.DATA, payload)
    assert [b.recv()[1] for _ in range(3)] == [b"one", b"", b"three"]


def test_channel_sends_plain_records(socks):
    a, b = socks
    RecordChannel(a, A2B, B2A, epoch=2).send(MsgType.DATA, b"hello")
    expected = _seal(b"hello", epoch=2, seq=0)
    assert recv_exactly(b, len(expected)) == expected


def test_channel_carries_the_largest_payload(channels):
    a, b = channels
    payload = bytes(MAX_PAYLOAD_LEN)
    sender = threading.Thread(target=a.send, args=(MsgType.DATA, payload), daemon=True)
    sender.start()
    assert b.recv() == (MsgType.DATA, payload)
    sender.join(timeout=5)


def test_channel_reassembles_partial_reads():
    stream = ByteStream(_seal(b"x" * 100) + _seal(b"y", seq=1), piece=3)
    channel = receiver(stream)
    assert channel.recv()[1] == b"x" * 100
    assert channel.recv()[1] == b"y"


def _flip_last_byte(record):
    return record[:-1] + bytes([record[-1] ^ 1])


@pytest.mark.parametrize(
    "bad",
    [
        _flip_last_byte(_seal(seq=1)),
        _seal(seq=0),  # replayed
        _seal(seq=2),  # skipped ahead
        _seal(seq=1, epoch=1),
        seal(ENC_B2A, MAC_B2A, MsgType.DATA, 0, 1, b"reflected"),
    ],
    ids=["tampered", "replayed", "reordered", "epoch", "wrong-direction"],
)
def test_channel_stops_receiving_after_a_rejected_record(bad):
    stream = ByteStream(_seal(seq=0) + bad + _seal(seq=1))
    channel = receiver(stream)
    channel.recv()
    with pytest.raises(RecordError):
        channel.recv()
    assert channel.recv_seq == 1
    with pytest.raises(RecordError, match="earlier failure"):
        channel.recv()


def test_channel_rejects_oversized_length_without_reading_the_body():
    header = struct.pack(HEADER_FORMAT, MsgType.DATA, 0, 0, MAX_PAYLOAD_LEN + 1)
    stream = ByteStream(header + b"body")
    with pytest.raises(RecordError, match="limit"):
        receiver(stream).recv()
    assert bytes(stream.data) == b"body"


@pytest.mark.parametrize("length", [0, 1, HEADER_LEN, HEADER_LEN + 3, -1])
def test_channel_reports_a_closed_connection(socks, channels, length):
    a, _ = socks
    record = _seal()
    a.sendall(record[:length])
    a.close()
    channel = channels[1]
    with pytest.raises(FramingError):
        channel.recv()
    assert channel.recv_seq == 0


def test_channel_stops_receiving_after_a_timeout(socks, channels):
    a, b = socks
    record = _seal()
    a.sendall(record[:5])
    b.settimeout(0.05)
    with pytest.raises(TimeoutError):
        channels[1].recv()
    a.sendall(record[5:])
    with pytest.raises(RecordError, match="earlier failure"):
        channels[1].recv()


def test_failed_send_consumes_the_seq_and_stops_sending():
    class Broken(ByteStream):
        def sendall(self, data):
            raise TimeoutError("send timed out")

    channel = RecordChannel(Broken(), A2B, B2A)
    with pytest.raises(TimeoutError):
        channel.send(MsgType.DATA, b"first")
    assert channel.send_seq == 1
    with pytest.raises(RecordError, match="earlier failure"):
        channel.send(MsgType.DATA, b"second")


def test_invalid_send_changes_nothing(channels):
    a, b = channels
    with pytest.raises(RecordError):
        a.send(MsgType.DATA, bytes(MAX_PAYLOAD_LEN + 1))
    assert a.send_seq == 0
    a.send(MsgType.DATA, b"still works")
    assert b.recv()[1] == b"still works"


def test_concurrent_sends_use_each_seq_once_without_interleaving():
    stream = ByteStream()
    sender = RecordChannel(stream, A2B, B2A)
    barrier = threading.Barrier(8)

    def work(index):
        barrier.wait(timeout=5)
        for number in range(25):
            sender.send(MsgType.DATA, f"{index}:{number}".encode() * 5)

    threads = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()

    channel = receiver(stream)
    received = {channel.recv()[1] for _ in range(200)}  # recv checks seq order
    assert received == {f"{i}:{n}".encode() * 5 for i in range(8) for n in range(25)}
    assert sender.send_seq == 200 and not stream.data


@pytest.mark.parametrize(
    "send_keys, recv_keys, epoch",
    [((b"short", MAC_A2B), B2A, 0), (A2B, (ENC_B2A, b""), 0), (A2B, B2A, MAX_EPOCH + 1)],
)
def test_channel_rejects_bad_setup(send_keys, recv_keys, epoch):
    with pytest.raises(RecordError):
        RecordChannel(ByteStream(), send_keys, recv_keys, epoch)
