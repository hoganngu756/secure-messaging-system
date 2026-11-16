"""Peer session state machine: HANDSHAKE, ESTABLISHED, MIGRATING, CLOSED."""
from enum import Enum


class SState(Enum):
    HANDSHAKE = 0
    ESTABLISHED = 1
    MIGRATING = 2
    CLOSED = 3


class Session:
    def __init__(self, sid, peer, send_dir, recv_dir, sock):
        self.sid, self.peer = sid, peer
        self.send_dir, self.recv_dir, self.sock = send_dir, recv_dir, sock
        self.state = SState.ESTABLISHED

    def send(self, text: str):
        raise NotImplementedError

    def on_record(self, rtype, payload):
        """Drop anything illegal in the current state; never change state on failure."""
        raise NotImplementedError

    def close(self):
        raise NotImplementedError
