"""Shared, locked state table: user states, pending requests, approved SIDs, timers."""
import threading
import time
from enum import Enum


class UserState(Enum):
    OFFLINE = 0
    IDLE = 1
    PENDING = 2
    BUSY = 3


class StateTable:
    def __init__(self):
        self.lock = threading.Lock()
        self.users: dict[str, UserState] = {}
        self.pending: dict[str, dict] = {}   # callee -> {caller, expires}
        self.sessions: dict[bytes, dict] = {}  # sid -> {a, b, endpoint, started}

    def set_idle(self, uid):
        with self.lock:
            self.users[uid] = UserState.IDLE

    def list_idle(self):
        with self.lock:
            return [u for u, s in self.users.items() if s is UserState.IDLE]

    def request_chat(self, caller, callee) -> bool:
        """Accepted only if both IDLE; both become PENDING."""
        raise NotImplementedError

    def accept(self, callee, endpoint, new_sid: bytes):
        raise NotImplementedError

    def decline_or_expire(self, callee):
        raise NotImplementedError

    def end(self, sid, uid):
        raise NotImplementedError

    def reap_expired(self):
        """Called periodically: expire requests and dead sessions."""
        raise NotImplementedError
