"""Server side of the login handshake."""

import logging
import socket
import time
from typing import Any

from common import handshake, kdf, prng
from common.constants import (
    DH_G,
    DH_P,
    DH_VALUE_LEN,
    LOGIN_CONFIRM_LABEL,
    MAX_SIGNATURE_LEN,
    NONCE_LEN,
    ServerState,
)
from common.encoding import PREFIX_LEN, EncodingError, pack_fields, unpack_fields
from common.framing import DeadlineSocket, FramingError, recv_frame, send_frame
from common.handshake import HandshakeError
from common.kdf import SessionKeys
from common.keys import KeyLoadError, load_public_key
from server.state import StateTable

logger = logging.getLogger(__name__)

MAX_UID_LEN = 32
MAX_HELLO_LEN = 3 * PREFIX_LEN + MAX_UID_LEN + NONCE_LEN + DH_VALUE_LEN
MAX_PROOF_LEN = PREFIX_LEN + MAX_SIGNATURE_LEN

_EXPECTED_ERRORS = (
    HandshakeError,
    FramingError,
    EncodingError,
    KeyLoadError,
    OSError,
    UnicodeError,
)


def handle_login(
    conn: socket.socket,
    state_table: StateTable,
    config: dict[str, Any],
) -> tuple[str, SessionKeys]:
    """Authenticate one user (U) to the server (S).

    Each message is one frame (see common/framing.py):
      1. U -> S: pack_fields(uid, N_c, X)
      2. S -> U: pack_fields(N_s, Y)
      3. U -> S: pack_fields(Sig_U(uid, N_c, N_s, X, Y))
      4. S -> U: key_confirmation(mac_b2a,
                     pack_fields(b"login-S", uid, N_c, N_s, X, Y))

    S checks the message sizes, the uid, that keys_dir holds the user's public
    key and the range of X before generating N_s and Y. N_s is accepted for one
    signature on this connection, within login_nonce_s of being sent; the same
    limit applies to receiving message 1. state_table.host_key must be the
    server's private key. The user then becomes IDLE.

    A user who is already online is refused after the signature is verified, so
    no confirmation is sent. If two logins for one user overlap, only one is
    accepted, though both may receive a confirmation.

    Returns (uid, session_keys) with the socket timeout restored. On any failure
    logs the reason, closes ``conn`` without sending an error, leaves the user's
    state unchanged and raises HandshakeError.
    """
    try:
        return _run_login(conn, state_table, config)
    except Exception as error:
        reason = f"{type(error).__name__}: {error}"
        logger.warning(
            "login failed: %s", reason, exc_info=not isinstance(error, _EXPECTED_ERRORS)
        )
        conn.close()
        raise HandshakeError(f"login failed: {reason}") from error


def _recv_fields(
    conn: socket.socket, deadline: float, max_len: int, count: int
) -> list[bytes]:
    reader = DeadlineSocket(conn, deadline, clock=time.monotonic)
    fields = unpack_fields(recv_frame(reader, max_len))
    if len(fields) != count:
        raise HandshakeError(f"expected {count} fields, got {len(fields)}")
    return fields


def _run_login(
    conn: socket.socket,
    state_table: StateTable,
    config: dict[str, Any],
) -> tuple[str, SessionKeys]:
    lifetime = config["timeouts"]["login_nonce_s"]
    previous_timeout = conn.gettimeout()

    uid_bytes, n_c, x_bytes = _recv_fields(
        conn, time.monotonic() + lifetime, MAX_HELLO_LEN, 3
    )
    if len(n_c) != NONCE_LEN:
        raise HandshakeError("N_c has the wrong length")
    if len(x_bytes) != DH_VALUE_LEN:
        raise HandshakeError("X has the wrong length")
    uid = uid_bytes.decode("ascii")
    public_key = load_public_key(config["keys_dir"], uid)
    x = int.from_bytes(x_bytes, "big")
    handshake.check_dh_value(x, DH_P)

    n_s = prng.new_nonce(state_table.host_key)
    exponent = prng.new_dh_exponent(DH_P, state_table.host_key)
    y_bytes = handshake.dh_public(DH_G, DH_P, exponent).to_bytes(DH_VALUE_LEN, "big")
    deadline = time.monotonic() + lifetime
    conn.settimeout(lifetime)
    send_frame(conn, pack_fields(n_s, y_bytes))

    (signature,) = _recv_fields(conn, deadline, MAX_PROOF_LEN, 1)
    if time.monotonic() >= deadline:
        raise HandshakeError("N_s expired")
    transcript = (uid_bytes, n_c, n_s, x_bytes, y_bytes)
    handshake.verify(public_key, signature, *transcript)
    # Checked only once the peer has proved it holds the user's key.
    if state_table.state_of(uid) is not ServerState.OFFLINE:
        raise HandshakeError(f"{uid} is already online")

    shared = pow(x, exponent, DH_P).to_bytes(DH_VALUE_LEN, "big")
    keys = kdf.derive_session_keys(shared, b"", n_c, n_s)
    confirmation = handshake.key_confirmation(
        keys.mac_b2a, pack_fields(LOGIN_CONFIRM_LABEL, *transcript)
    )
    conn.settimeout(lifetime)
    send_frame(conn, confirmation)
    conn.settimeout(previous_timeout)

    # Last, so that nothing can fail after the user is marked online.
    if not state_table.set_online(uid):
        raise HandshakeError(f"{uid} is already online")
    return uid, keys
