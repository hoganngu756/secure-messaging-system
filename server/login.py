# Owner: Person A (server side)
"""Server side of the login handshake."""

import socket
from typing import Any

from common.kdf import SessionKeys
from server.state import StateTable


def handle_login(
    conn: socket.socket,
    state_table: StateTable,
    config: dict[str, Any],
) -> tuple[str, SessionKeys]:
    """Authenticate one user (U) to the server (S).

    Flow:
      1. U -> S: uid, N_c, X
      2. S -> U: N_s, Y          (N_s is one-time and expires after 10 s)
      3. U -> S: Sig_U(uid, N_c, N_s, X, Y)
      4. S -> U: key-confirmation MAC

    S range-checks X, verifies the signature with keys/<uid>.pub.pem, rejects an
    expired or reused N_s, derives the session keys and sends the confirmation.
    The user then becomes IDLE.

    Returns (uid, session_keys). Raises HandshakeError on any failure, leaving
    the user's state unchanged.
    """
    raise NotImplementedError
