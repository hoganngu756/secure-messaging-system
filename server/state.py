# Owner: Person A (server side)
"""Thread-safe table of user states and chat sessions."""

import threading

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


class StateTable:
    """Shared server state. Every method must hold ``self.lock``."""

    def __init__(self, host_key: RSAPrivateKey, chat_request_timeout_s: float = 30.0) -> None:
        """``host_key`` is the server key, used to generate session IDs."""
        self.host_key = host_key
        self.chat_request_timeout_s = chat_request_timeout_s
        self.lock = threading.Lock()

    def set_online(self, uid: str, online: bool = True) -> None:
        """Mark a user IDLE (online) or OFFLINE.

        Going offline also cancels the user's pending request or session and
        returns the other party to IDLE.
        """
        raise NotImplementedError

    def list_idle(self, exclude: str | None = None) -> list[str]:
        """Return the sorted IDs of IDLE users, omitting ``exclude``."""
        raise NotImplementedError

    def request_chat(self, requester: str, target: str) -> bool:
        """Start a chat request.

        Succeeds only if the two users differ and both are IDLE; both then become
        PENDING and the request expires after 30 s (chat_request_timeout_s).
        The check and the update happen atomically. Returns False otherwise.
        """
        raise NotImplementedError

    def accept(self, requester: str, target: str) -> bytes | None:
        """Accept a pending, unexpired request from ``requester`` to ``target``.

        Creates a random SID approved for exactly this pair, marks both users
        BUSY and returns the SID. Returns None if there is no such request.
        """
        raise NotImplementedError

    def decline_or_expire(self, requester: str, target: str) -> None:
        """Drop a declined or expired request and return both users to IDLE.

        Does nothing if that request is no longer pending.
        """
        raise NotImplementedError

    def end_session(self, sid: bytes, uid: str) -> None:
        """End session ``sid`` as reported by ``uid`` and return both users to IDLE.

        Ignored unless ``uid`` is one of the two members of the session.
        """
        raise NotImplementedError
