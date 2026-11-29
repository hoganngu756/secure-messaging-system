"""Payloads of server-channel records.

A payload is the plaintext of one record, whose type is the MsgType. Each payload is built with
pack_fields. User IDs and hosts are ASCII, and a port is 2 bytes, big-endian.
"""

import re
from collections.abc import Sequence

from common.constants import SID_LEN, Endpoint
from common.encoding import EncodingError, pack_fields, unpack_fields
from common.keys import KeyLoadError, validate_uid

MAX_LIST_USERS = 1000
MAX_PORT = 65535
PORT_LEN = 2
HOST_PATTERN = re.compile(r"[A-Za-z0-9.-]{1,255}")


class MessageError(ValueError):
    """Raised when a payload cannot be encoded or decoded."""


def _unpack(payload: bytes) -> list[bytes]:
    try:
        return unpack_fields(payload)
    except EncodingError as error:
        raise MessageError(str(error)) from error


def _unpack_exactly(payload: bytes, count: int) -> list[bytes]:
    fields = _unpack(payload)
    if len(fields) != count:
        raise MessageError(f"expected {count} fields, got {len(fields)}")
    return fields


def _check_uid(uid: str) -> str:
    if not isinstance(uid, str):
        raise MessageError("user ID must be a string")
    try:
        validate_uid(uid)
    except KeyLoadError as error:
        raise MessageError(str(error)) from error
    return uid


def _encode_uid(uid: str) -> bytes:
    return _check_uid(uid).encode("ascii")


def _decode_uid(field: bytes) -> str:
    try:
        uid = field.decode("ascii")
    except UnicodeDecodeError as error:
        raise MessageError("user ID is not ASCII") from error
    return _check_uid(uid)


def _check_sid(sid: bytes) -> bytes:
    if not isinstance(sid, bytes) or len(sid) != SID_LEN:
        raise MessageError(f"SID must be {SID_LEN} bytes")
    return sid


def _check_host(host: str) -> str:
    if not isinstance(host, str) or not HOST_PATTERN.fullmatch(host):
        raise MessageError("invalid host")
    return host


def _check_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= MAX_PORT:
        raise MessageError("invalid port")
    return port


def _encode_endpoint(endpoint: Endpoint) -> tuple[bytes, bytes]:
    if not isinstance(endpoint, tuple) or len(endpoint) != 2:
        raise MessageError("endpoint must be (host, port)")
    host, port = endpoint
    return _check_host(host).encode("ascii"), _check_port(port).to_bytes(PORT_LEN, "big")


def _decode_endpoint(host_field: bytes, port_field: bytes) -> Endpoint:
    try:
        host = host_field.decode("ascii")
    except UnicodeDecodeError as error:
        raise MessageError("host is not ASCII") from error
    if len(port_field) != PORT_LEN:
        raise MessageError(f"port must be {PORT_LEN} bytes")
    return _check_host(host), _check_port(int.from_bytes(port_field, "big"))


def encode_list_request() -> bytes:
    """Encode LIST, user to server: an empty payload."""
    return pack_fields()


def decode_list_request(payload: bytes) -> None:
    """Check that a LIST request has no fields."""
    _unpack_exactly(payload, 0)


def encode_list_reply(uids: Sequence[str]) -> bytes:
    """Encode LIST, server to user: one field per idle user, at most MAX_LIST_USERS."""
    if not isinstance(uids, Sequence) or isinstance(uids, str):
        raise MessageError("user IDs must be a sequence of strings")
    if len(uids) > MAX_LIST_USERS:
        raise MessageError(f"more than {MAX_LIST_USERS} users")
    return pack_fields(*(_encode_uid(uid) for uid in uids))


def decode_list_reply(payload: bytes) -> list[str]:
    """Return the user IDs in a LIST reply."""
    fields = _unpack(payload)
    if len(fields) > MAX_LIST_USERS:
        raise MessageError(f"more than {MAX_LIST_USERS} users")
    return [_decode_uid(field) for field in fields]


def encode_chat_req(target: str) -> bytes:
    """Encode CHAT_REQ, user to server."""
    return pack_fields(_encode_uid(target))


def decode_chat_req(payload: bytes) -> str:
    """Return the target of a CHAT_REQ."""
    (target,) = _unpack_exactly(payload, 1)
    return _decode_uid(target)


def encode_incoming(requester: str) -> bytes:
    """Encode INCOMING, server to target."""
    return pack_fields(_encode_uid(requester))


def decode_incoming(payload: bytes) -> str:
    """Return the requester named in an INCOMING."""
    (requester,) = _unpack_exactly(payload, 1)
    return _decode_uid(requester)


def encode_accept(requester: str, endpoint: Endpoint) -> bytes:
    """Encode ACCEPT, target to server, with the endpoint the target listens on."""
    return pack_fields(_encode_uid(requester), *_encode_endpoint(endpoint))


def decode_accept(payload: bytes) -> tuple[str, Endpoint]:
    """Return (requester_uid, endpoint) from an ACCEPT."""
    requester, host, port = _unpack_exactly(payload, 3)
    return _decode_uid(requester), _decode_endpoint(host, port)


def encode_decline_request(requester: str) -> bytes:
    """Encode DECLINE, target to server."""
    return pack_fields(_encode_uid(requester))


def decode_decline_request(payload: bytes) -> str:
    """Return the requester being declined."""
    (requester,) = _unpack_exactly(payload, 1)
    return _decode_uid(requester)


def encode_decline_notice(other: str) -> bytes:
    """Encode DECLINE, server to user: a request with ``other`` was declined, refused or expired."""
    return pack_fields(_encode_uid(other))


def decode_decline_notice(payload: bytes) -> str:
    """Return the other user named in a DECLINE from the server."""
    (other,) = _unpack_exactly(payload, 1)
    return _decode_uid(other)


def encode_approved(sid: bytes, peer_uid: str, endpoint: Endpoint) -> bytes:
    """Encode APPROVED, server to both users."""
    return pack_fields(_check_sid(sid), _encode_uid(peer_uid), *_encode_endpoint(endpoint))


def decode_approved(payload: bytes) -> tuple[bytes, str, Endpoint]:
    """Return (sid, peer_uid, endpoint) from an APPROVED."""
    sid, peer_uid, host, port = _unpack_exactly(payload, 4)
    return _check_sid(sid), _decode_uid(peer_uid), _decode_endpoint(host, port)


def encode_end(sid: bytes) -> bytes:
    """Encode END, user to server."""
    return pack_fields(_check_sid(sid))


def decode_end(payload: bytes) -> bytes:
    """Return the SID of an END."""
    (sid,) = _unpack_exactly(payload, 1)
    return _check_sid(sid)
