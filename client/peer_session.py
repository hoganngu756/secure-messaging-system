# Owner: Person B (peer side + MTD)
"""Direct, authenticated and encrypted session between two clients."""

import socket
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common.constants import Endpoint, MsgType, SessionState


class PeerSession:
    """One session with one peer, identified by a server-approved SID."""

    def __init__(
        self,
        config: dict[str, Any],
        my_id: str,
        peer_id: str,
        sid: bytes,
        private_key: RSAPrivateKey,
    ) -> None:
        self.config = config
        self.my_id = my_id
        self.peer_id = peer_id
        self.sid = sid
        self.private_key = private_key
        self.state = SessionState.HANDSHAKE

    def connect_as_initiator(self, endpoint: Endpoint) -> None:
        """Connect to the responder and run the signed DH handshake.

        Sets state to ESTABLISHED after the peer's key confirmation verifies.
        Raises HandshakeError and sets state to CLOSED on failure.
        """
        raise NotImplementedError

    def accept_as_responder(self, listener: socket.socket) -> None:
        """Accept the initiator on ``listener`` and run the handshake.

        Order matters:
          1. Check the SID was approved by the server for this exact pair,
             BEFORE verifying any signature.
          2. Verify the signature and range-check the DH value.
          3. Exchange key confirmations.
          4. Only after key confirmation succeeds, mark the SID used.

        A failed attempt (such as a copied first message) must not use up the
        SID: keep listening until the handshake window (60 s) closes. Raises
        HandshakeError if no valid handshake completes in time.
        """
        raise NotImplementedError

    def send(self, plaintext: bytes, msg_type: MsgType = MsgType.DATA) -> None:
        """Seal and send one record, then advance the send sequence number."""
        raise NotImplementedError

    def recv(self) -> tuple[MsgType, bytes]:
        """Receive and open the next record, returning (msg_type, plaintext).

        A record that fails verification is rejected with RecordError and does
        not advance the receive sequence number.
        """
        raise NotImplementedError

    def close(self) -> None:
        """Send CLOSE if possible, close the socket and set state to CLOSED."""
        raise NotImplementedError
