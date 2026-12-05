import socket

import pytest

from common.framing import DeadlineSocket, FramingError, recv_exactly, recv_frame, send_frame


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    with a, b:
        yield a, b


def test_round_trip_of_consecutive_frames(pair):
    a, b = pair
    for data in (b"one", b"", b"three" * 100):
        send_frame(a, data)
    assert [recv_frame(b, 1000) for _ in range(3)] == [b"one", b"", b"three" * 100]


def test_wire_format(pair):
    a, b = pair
    send_frame(a, b"abc")
    assert recv_exactly(b, 7) == b"\x00\x00\x00\x03abc"


def test_recv_exactly_joins_partial_reads():
    class Trickle:
        def __init__(self):
            self.chunks = [b"ab", b"c", b"def"]

        def recv(self, n):
            return self.chunks.pop(0)

    assert recv_exactly(Trickle(), 6) == b"abcdef"


def test_frame_at_the_limit_is_accepted(pair):
    a, b = pair
    send_frame(a, b"x" * 10)
    assert recv_frame(b, 10) == b"x" * 10


@pytest.mark.parametrize("length", [11, 2**32 - 1])
def test_oversized_frame_rejected_without_reading_the_body(pair, length):
    a, b = pair
    a.sendall(length.to_bytes(4, "big"))
    with pytest.raises(FramingError, match="exceeds"):
        recv_frame(b, 10)


@pytest.mark.parametrize(
    "sent", [b"", b"\x00\x00", b"\x00\x00\x00\x05", b"\x00\x00\x00\x05abc"]
)
def test_eof_raises(pair, sent):
    a, b = pair
    a.sendall(sent)
    a.close()
    with pytest.raises(FramingError, match="closed"):
        recv_frame(b, 10)


def test_deadline_socket_reads_before_deadline(pair):
    a, b = pair
    send_frame(a, b"ok")
    assert recv_frame(DeadlineSocket(b, 10.0, clock=lambda: 9.0), 10) == b"ok"


def test_deadline_socket_refuses_to_read_after_deadline(pair):
    a, b = pair
    send_frame(a, b"late")
    with pytest.raises(TimeoutError):
        recv_frame(DeadlineSocket(b, 10.0, clock=lambda: 10.0), 10)
