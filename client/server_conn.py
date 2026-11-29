# Owner: Person A (server side)
"""Client side of the server channel."""

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common.constants import Endpoint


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

    def login(self) -> None:
        """Connect and run the login handshake (see server/login.py).

        Raises HandshakeError if the server's key confirmation is wrong.
        """
        raise NotImplementedError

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
