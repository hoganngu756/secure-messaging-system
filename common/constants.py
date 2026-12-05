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

DH_P = int.from_bytes(bytes.fromhex(
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1 "
    "29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD "
    "EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245 "
    "E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED "
    "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D "
    "C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F "
    "83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D "
    "670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B "
    "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9 "
    "DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510 "
    "15728E5A 8AACAA68 FFFFFFFF FFFFFFFF "
))
"""The 2048-bit MODP prime of RFC 3526, group 14."""

DH_G = 2
"""The generator for DH_P."""

DH_VALUE_LEN = 256
"""Bytes in an encoded DH public value or shared secret.

X, Y and g^(xy) are always this long, big-endian, wherever they are sent,
signed, hashed or passed to the KDF.
"""

LOGIN_CONFIRM_LABEL = b"login-S"
"""First field of the transcript in the server's login key confirmation."""

MAX_SIGNATURE_LEN = 1024
"""Longest accepted RSA signature (an 8192-bit key)."""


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
