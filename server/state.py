"""Thread-safe table of user states and chat sessions."""

import threading
import time
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common import prng
from common.constants import ServerState

Pair = tuple[str, str]
"""A chat's two users as (requester, target)."""


class StateTable:
    """Shared server state. Every public method holds ``self.lock``.

    A user is OFFLINE until set_online() succeeds. A PENDING user belongs to
    exactly one request, and a BUSY user to exactly one session. Expired requests
    are dropped before any method reads or changes the table.
    """

    def __init__(
        self,
        host_key: RSAPrivateKey,
        chat_request_timeout_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``host_key`` is the server key, used to generate session IDs.

        ``clock`` returns the current time in seconds; tests replace it.
        """
        self.host_key = host_key
        self.chat_request_timeout_s = chat_request_timeout_s
        self.lock = threading.Lock()
        self._clock = clock
        self._states: dict[str, ServerState] = {}  # online users only
        self._pending: dict[Pair, float] = {}  # request -> expiry time
        self._sessions: dict[bytes, Pair] = {}  # SID -> members
        self._expired: list[Pair] = []  # not yet collected by expire_requests()

    def state_of(self, uid: str) -> ServerState:
        """Return the user's current state."""
        with self.lock:
            self._expire_locked()
            return self._state_locked(uid)

    def set_online(self, uid: str, online: bool = True) -> bool:
        """Mark a user IDLE (online) or OFFLINE.

        Going online fails, returning False, if the user is already online, so a
        second login cannot disturb the first. A connection must only take the
        user offline if its own call to go online succeeded.

        Going offline also cancels the user's pending request or session and
        returns the other party to IDLE. Returns False if already offline.
        """
        with self.lock:
            self._expire_locked()
            if online:
                if uid in self._states:
                    return False
                self._states[uid] = ServerState.IDLE
                return True

            if uid not in self._states:
                return False
            self._disconnect_locked(uid)
            return True

    def disconnect(self, uid: str) -> list[Pair]:
        """Take a user offline and return the pending requests this cancelled.

        Has the effect of set_online(uid, False). Returns the (requester, target)
        pairs involving ``uid``, or an empty list if the user was not online.
        """
        with self.lock:
            self._expire_locked()
            return self._disconnect_locked(uid)

    def list_idle(self, exclude: str | None = None) -> list[str]:
        """Return the sorted IDs of IDLE users, omitting ``exclude``."""
        with self.lock:
            self._expire_locked()
            return sorted(
                uid
                for uid, state in self._states.items()
                if state is ServerState.IDLE and uid != exclude
            )

    def request_chat(self, requester: str, target: str) -> bool:
        """Start a chat request.

        Succeeds only if the two users differ and both are IDLE; both then become
        PENDING and the request expires after 30 s (chat_request_timeout_s).
        The check and the update happen atomically. Returns False otherwise.
        """
        with self.lock:
            self._expire_locked()
            if requester == target or not (
                self._state_locked(requester) is ServerState.IDLE
                and self._state_locked(target) is ServerState.IDLE
            ):
                return False
            pair = (requester, target)
            self._pending[pair] = self._clock() + self.chat_request_timeout_s
            self._states[requester] = self._states[target] = ServerState.PENDING
            # An uncollected notice about an older request would now mislead.
            self._expired = [old for old in self._expired if old != pair]
            return True

    def accept(self, requester: str, target: str) -> bytes | None:
        """Accept a pending, unexpired request from ``requester`` to ``target``.

        Creates a random SID approved for exactly this pair, marks both users
        BUSY and returns the SID. Returns None if there is no such request.
        """
        with self.lock:
            self._expire_locked()
            pair = (requester, target)
            if pair not in self._pending:
                return None
            sid = prng.new_sid(self.host_key)  # first, so a failure changes nothing
            del self._pending[pair]
            self._sessions[sid] = pair
            self._states[requester] = self._states[target] = ServerState.BUSY
            return sid

    def decline_or_expire(self, requester: str, target: str) -> bool:
        """Drop a declined or expired request and return both users to IDLE.

        Returns True if this call dropped a pending request. Does nothing and
        returns False if that request is no longer pending.
        """
        with self.lock:
            self._expire_locked()
            pair = (requester, target)
            if self._pending.pop(pair, None) is None:
                return False
            self._set_idle_locked(pair)
            return True

    def expire_requests(self) -> list[Pair]:
        """Return requests that timed out since the last call.

        The server calls this periodically so it can notify the users. Each
        expired request is returned once.
        """
        with self.lock:
            self._expire_locked()
            expired, self._expired = self._expired, []
            return expired

    def end_session(self, sid: bytes, uid: str) -> bool:
        """End session ``sid`` as reported by ``uid`` and return both users to IDLE.

        Returns True if the session ended. Ignored, returning False, unless
        ``uid`` is one of the two members of the session.
        """
        with self.lock:
            self._expire_locked()
            if uid not in self._sessions.get(sid, ()):
                return False
            self._set_idle_locked(self._sessions.pop(sid))
            return True

    # The helpers below require self.lock to be held.

    def _state_locked(self, uid: str) -> ServerState:
        return self._states.get(uid, ServerState.OFFLINE)

    def _set_idle_locked(self, pair: Pair) -> None:
        for uid in pair:
            self._states[uid] = ServerState.IDLE

    def _disconnect_locked(self, uid: str) -> list[Pair]:
        cancelled = [pair for pair in self._pending if uid in pair]
        for pair in cancelled:
            del self._pending[pair]
            self._set_idle_locked(pair)
        for sid in [sid for sid, pair in self._sessions.items() if uid in pair]:
            self._set_idle_locked(self._sessions.pop(sid))
        self._states.pop(uid, None)
        return cancelled

    def _expire_locked(self) -> None:
        now = self._clock()
        for pair in [pair for pair, deadline in self._pending.items() if now >= deadline]:
            del self._pending[pair]
            self._set_idle_locked(pair)
            self._expired.append(pair)
