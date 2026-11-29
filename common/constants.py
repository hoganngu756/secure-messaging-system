# Owner: shared (interface file: changes need a heads-up and an API.md update)
"""Message types, state enums and wire-format sizes."""

from enum import Enum, IntEnum

Endpoint = tuple[str, int]
"""A TCP endpoint as (host, port)."""

HEADER_FORMAT = ">BIQI"
"""Record header: type (u8), epoch (u32), seq (u64), length (u32), big-endian."""

HEADER_LEN = 17
TAG_LEN = 32
KEY_LEN = 32
NONCE_LEN = 16
SID_LEN = 16
MAX_PAYLOAD_LEN = 65536


class MsgType(IntEnum):
    """Record type byte."""

    # Server channel
    LIST = 1
    CHAT_REQ = 2
    INCOMING = 3
    ACCEPT = 4
    DECLINE = 5
    APPROVED = 6
    END = 7

    # Peer channel
    DATA = 32
    CLOSE = 33
    MIG_REQ = 34
    MIG_ACK = 35
    RESUME = 36
    RESUME_OK = 37


class ServerState(Enum):
    """A user's state as tracked by the server."""

    OFFLINE = "offline"
    IDLE = "idle"
    PENDING = "pending"
    BUSY = "busy"


class SessionState(Enum):
    """State of a peer-to-peer session."""

    HANDSHAKE = "handshake"
    ESTABLISHED = "established"
    MIGRATING = "migrating"
    CLOSED = "closed"
