"""Length-prefixed frames over a stream socket.

Each frame is a 4-byte big-endian length followed by that many bytes.
"""

import socket
import time
from collections.abc import Callable

PREFIX_LEN = 4
MAX_FRAME_LEN = 2 ** (8 * PREFIX_LEN) - 1


class FramingError(Exception):
    """Raised when a connection closes mid-read or a frame is too long."""


class DeadlineSocket:
    """Limit the total time spent reading from a socket.

    A socket timeout applies to each recv() separately, so a peer sending one
    byte at a time could avoid it. Each recv() here gets only the time left
    before ``deadline``, as measured by ``clock``.
    """

    def __init__(
        self,
        sock: socket.socket,
        deadline: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.sock = sock
        self.deadline = deadline
        self.clock = clock

    def recv(self, n: int) -> bytes:
        """Receive up to ``n`` bytes; raise TimeoutError past the deadline."""
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise TimeoutError("deadline expired")
        self.sock.settimeout(remaining)
        return self.sock.recv(n)


def recv_exactly(sock: socket.socket | DeadlineSocket, n: int) -> bytes:
    """Return exactly ``n`` bytes; raise FramingError if the connection closes first."""
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise FramingError(f"connection closed after {len(data)} of {n} bytes")
        data += chunk
    return bytes(data)


def send_frame(sock: socket.socket, data: bytes) -> None:
    """Send ``data`` as one frame."""
    if len(data) > MAX_FRAME_LEN:
        raise FramingError("frame is too long for a 4-byte length prefix")
    sock.sendall(len(data).to_bytes(PREFIX_LEN, "big") + data)


def recv_frame(sock: socket.socket | DeadlineSocket, max_len: int) -> bytes:
    """Receive one frame of at most ``max_len`` bytes.

    The length is checked before the body is read or allocated. Raises
    FramingError if it is too large or the connection closes early.
    """
    length = int.from_bytes(recv_exactly(sock, PREFIX_LEN), "big")
    if length > max_len:
        raise FramingError(f"frame of {length} bytes exceeds the limit of {max_len}")
    return recv_exactly(sock, length)
