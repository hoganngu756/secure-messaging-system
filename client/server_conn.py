"""Client side of the server channel."""

import hmac
import socket
import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common import handshake, kdf, prng
from common.constants import (
    DH_G,
    DH_P,
    DH_VALUE_LEN,
    LOGIN_CONFIRM_LABEL,
    NONCE_LEN,
    TAG_LEN,
    Endpoint,
)
from common.encoding import PREFIX_LEN, pack_fields, unpack_fields
from common.framing import DeadlineSocket, recv_frame, send_frame
from common.handshake import HandshakeError
from common.kdf import SessionKeys
from common.keys import validate_uid
from common.records import RecordChannel

MAX_CHALLENGE_LEN = 2 * PREFIX_LEN + NONCE_LEN + DH_VALUE_LEN


@dataclass(frozen=True)
class ChatApproval:
    """A chat the server has approved."""

    sid: bytes
    peer_id: str
    endpoint: Endpoint


class ServerConnection:
    """An authenticated connection to the central server."""

    def __init__(self, config: dict[str, Any], uid: str, private_key: RSAPrivateKey) -> None:
        self.config = config
        self.uid = uid
        self.private_key = private_key
        # Set by login().
        self.sock: socket.socket | None = None
        self.keys: SessionKeys | None = None
        self.channel: RecordChannel | None = None

    def login(self) -> None:
        """Connect and run the login handshake (see server/login.py).

        On success sets sock, keys and channel, the record channel to the server
        at epoch 0. Raises HandshakeError if already connected, or if the
        connection or any handshake step fails, including a wrong key
        confirmation; the socket is then closed. The server is not authenticated.
        """
        if self.sock is not None:
            raise HandshakeError("already logged in")
        server = self.config["server"]
        timeout = self.config["timeouts"]["login_nonce_s"]
        sock = None
        try:
            validate_uid(self.uid)
            sock = socket.create_connection((server["host"], server["port"]), timeout)
            keys = self._exchange(sock, timeout)
            sock.settimeout(None)
        except Exception as error:
            if sock is not None:
                sock.close()
            raise HandshakeError(f"login failed: {type(error).__name__}: {error}") from error
        self.sock = sock
        self.keys = keys
        self.channel = RecordChannel(
            sock,
            send_keys=(keys.enc_a2b, keys.mac_a2b),
            recv_keys=(keys.enc_b2a, keys.mac_b2a),
        )

    def _exchange(self, sock: socket.socket, timeout: float) -> SessionKeys:
        """Run the client side of the handshake on a connected socket."""
        uid = self.uid.encode("ascii")
        n_c = prng.new_nonce(self.private_key)
        exponent = prng.new_dh_exponent(DH_P, self.private_key)
        x_bytes = handshake.dh_public(DH_G, DH_P, exponent).to_bytes(DH_VALUE_LEN, "big")
        send_frame(sock, pack_fields(uid, n_c, x_bytes))

        reader = DeadlineSocket(sock, time.monotonic() + timeout, clock=time.monotonic)
        fields = unpack_fields(recv_frame(reader, MAX_CHALLENGE_LEN))
        if len(fields) != 2:
            raise HandshakeError(f"expected 2 fields, got {len(fields)}")
        n_s, y_bytes = fields
        if len(n_s) != NONCE_LEN or len(y_bytes) != DH_VALUE_LEN:
            raise HandshakeError("N_s or Y has the wrong length")
        y = int.from_bytes(y_bytes, "big")
        handshake.check_dh_value(y, DH_P)

        transcript = (uid, n_c, n_s, x_bytes, y_bytes)
        signature = handshake.sign(self.private_key, *transcript)
        sock.settimeout(timeout)
        send_frame(sock, pack_fields(signature))

        shared = pow(y, exponent, DH_P).to_bytes(DH_VALUE_LEN, "big")
        keys = kdf.derive_session_keys(shared, b"", n_c, n_s)
        reader.deadline = time.monotonic() + timeout
        received = recv_frame(reader, TAG_LEN)
        expected = handshake.key_confirmation(
            keys.mac_b2a, pack_fields(LOGIN_CONFIRM_LABEL, *transcript)
        )
        if not hmac.compare_digest(received, expected):
            raise HandshakeError("wrong key confirmation from the server")
        return keys

    def list_idle(self) -> list[str]:
        """Return the IDs of users currently IDLE."""
        raise NotImplementedError

    def request_chat(self, target: str) -> ChatApproval | None:
        """Ask to chat with ``target``.

        Blocks until the server replies. Returns the approval (SID and the
        target's listening endpoint), or None if declined, expired or refused.
        """
        raise NotImplementedError

    def accept(self, requester: str, endpoint: Endpoint) -> ChatApproval | None:
        """Accept a request, advertising the endpoint this client listens on.

        Returns the approval carrying the SID, or None if the request expired.
        """
        raise NotImplementedError

    def decline(self, requester: str) -> None:
        """Decline an incoming request."""
        raise NotImplementedError

    def report_end(self, sid: bytes) -> None:
        """Tell the server that session ``sid`` has ended."""
        raise NotImplementedError
