"""Client side of the server channel.

After login, a receive thread is the only reader of the channel. It hands each
reply to the call waiting for it and queues other notices for next_event().
"""

import hmac
import logging
import socket
import threading
import time
from collections import deque
from collections.abc import Callable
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
    MsgType,
)
from common.encoding import PREFIX_LEN, pack_fields, unpack_fields
from common.framing import DeadlineSocket, FramingError, recv_frame, send_frame
from common.handshake import HandshakeError
from common.kdf import SessionKeys
from common.keys import KeyLoadError, validate_uid
from common.messages import (
    MessageError,
    decode_approved,
    decode_decline_notice,
    decode_incoming,
    decode_list_reply,
    encode_accept,
    encode_chat_req,
    encode_decline_request,
    encode_end,
    encode_list_request,
)
from common.records import RecordChannel, RecordError

logger = logging.getLogger(__name__)

MAX_CHALLENGE_LEN = 2 * PREFIX_LEN + NONCE_LEN + DH_VALUE_LEN
REQUEST_MARGIN_S = 2.0
THREAD_JOIN_S = 5.0


class ServerConnectionError(Exception):
    """Raised when a call is invalid or the server connection is not usable."""


@dataclass(frozen=True)
class ChatApproval:
    """A chat the server has approved."""

    sid: bytes
    peer_id: str
    endpoint: Endpoint


@dataclass(frozen=True)
class Incoming:
    """``requester`` asks to chat."""

    requester: str


@dataclass(frozen=True)
class Withdrawn:
    """A request involving ``other`` ended while no call was waiting for it."""

    other: str


@dataclass(frozen=True)
class Disconnected:
    """The connection to the server has ended."""


Event = Incoming | Withdrawn | Disconnected


@dataclass(eq=False)
class _Waiter:
    """A call waiting for a reply of one of ``msg_types`` concerning ``peer``."""

    msg_types: tuple[MsgType, ...]
    peer: str | None = None
    done: bool = False
    result: Any = None


def _encode(encoder: Callable[..., bytes], *args: Any) -> bytes:
    try:
        return encoder(*args)
    except MessageError as error:
        raise ServerConnectionError(str(error)) from error


class ServerConnection:
    """An authenticated connection to the central server.

    Methods may be called from several threads. Apart from close(), they raise
    ServerConnectionError before login() and after the connection has ended.
    """

    def __init__(self, config: dict[str, Any], uid: str, private_key: RSAPrivateKey) -> None:
        self.config = config
        self.uid = uid
        self.private_key = private_key
        # Set by login().
        self.sock: socket.socket | None = None
        self.keys: SessionKeys | None = None
        self.channel: RecordChannel | None = None
        self._condition = threading.Condition()  # guards _closed, _waiters and _events
        self._closed = False
        self._waiters: list[_Waiter] = []
        self._events: deque[Event] = deque()
        self._thread: threading.Thread | None = None
        self._send_lock = threading.Lock()

    def login(self) -> None:
        """Connect and run the login handshake (see server/login.py).

        On success sets sock, keys and channel, the record channel to the server
        at epoch 0, and starts the receive thread. Raises HandshakeError if
        already connected, or if the connection or any handshake step fails,
        including a wrong key confirmation; the socket is then closed. Raises
        ServerConnectionError if close() has been called. The server is not
        authenticated.
        """
        if self._closed:
            raise ServerConnectionError("the connection is closed")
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
        with self._condition:
            if self._closed:  # close() was called during the handshake
                sock.close()
                raise ServerConnectionError("the connection is closed")
            self.sock = sock
            self.keys = keys
            self.channel = RecordChannel(
                sock,
                send_keys=(keys.enc_a2b, keys.mac_a2b),
                recv_keys=(keys.enc_b2a, keys.mac_b2a),
            )
            self._thread = threading.Thread(target=self._receive, daemon=True)
            self._thread.start()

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
        """Return the IDs of other users currently IDLE."""
        return self._call(MsgType.LIST, encode_list_request(), _Waiter((MsgType.LIST,)))

    def request_chat(self, target: str) -> ChatApproval | None:
        """Ask to chat with ``target``.

        Blocks until the server replies. Returns the approval (SID and the
        target's listening endpoint), or None if declined, expired or refused,
        including when nothing arrives within chat_request_s plus a short margin.
        """
        try:
            validate_uid(target)
        except (KeyLoadError, TypeError) as error:
            raise ServerConnectionError("invalid user ID") from error
        timeout = self.config["timeouts"]["chat_request_s"] + REQUEST_MARGIN_S
        waiter = _Waiter((MsgType.APPROVED, MsgType.DECLINE), target)
        return self._call(MsgType.CHAT_REQ, _encode(encode_chat_req, target), waiter, timeout)

    def accept(self, requester: str, endpoint: Endpoint) -> ChatApproval | None:
        """Accept a request, advertising the endpoint this client listens on.

        Blocks until the server replies. Returns the approval carrying the SID,
        or None if the request expired or was withdrawn.
        """
        payload = _encode(encode_accept, requester, endpoint)
        waiter = _Waiter((MsgType.APPROVED, MsgType.DECLINE), requester)
        return self._call(MsgType.ACCEPT, payload, waiter)

    def decline(self, requester: str) -> None:
        """Decline an incoming request. The server sends no reply."""
        self._send(MsgType.DECLINE, _encode(encode_decline_request, requester))

    def report_end(self, sid: bytes) -> None:
        """Tell the server that session ``sid`` has ended. The server sends no reply."""
        self._send(MsgType.END, _encode(encode_end, sid))

    def next_event(self, timeout: float | None = None) -> Event | None:
        """Return the oldest queued event, waiting up to ``timeout`` seconds.

        Returns None on timeout. Events already queued, ending with Disconnected,
        are still returned after the connection ends; once they are used up,
        raises ServerConnectionError.
        """
        with self._condition:
            if self.channel is None:
                raise ServerConnectionError("not logged in")
            if not self._condition.wait_for(lambda: self._events or self._closed, timeout):
                return None
            if self._events:
                return self._events.popleft()
            raise ServerConnectionError("the connection is closed")

    def close(self) -> None:
        """Close the connection and stop the receive thread.

        Waiting calls raise ServerConnectionError. Safe to call more than once,
        from any thread.
        """
        self._disconnect()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(THREAD_JOIN_S)
        if self.sock is not None:
            with self._send_lock:  # no send is using the socket
                self.sock.close()

    def _send(self, msg_type: MsgType, payload: bytes, waiter: _Waiter | None = None) -> None:
        """Send one record, first registering ``waiter`` for its reply."""
        with self._send_lock:  # keeps waiters in the order their requests are sent
            with self._condition:
                if self.channel is None:
                    raise ServerConnectionError("not logged in")
                if self._closed:
                    raise ServerConnectionError("the connection is closed")
                if waiter is not None:
                    self._waiters.append(waiter)
            try:
                self.channel.send(msg_type, payload)
            except (OSError, RecordError) as error:
                self._disconnect()
                raise ServerConnectionError(f"send failed: {error}") from error

    def _call(
        self,
        msg_type: MsgType,
        payload: bytes,
        waiter: _Waiter,
        timeout: float | None = None,
    ) -> Any:
        """Send a request and return its reply, or None after ``timeout`` seconds."""
        self._send(msg_type, payload, waiter)
        with self._condition:
            self._condition.wait_for(lambda: waiter.done or self._closed, timeout)
            if waiter.done:
                return waiter.result
            if self._closed:
                raise ServerConnectionError("the connection closed while waiting")
            self._waiters.remove(waiter)
            return None

    def _receive(self) -> None:
        try:
            while True:
                self._route(*self.channel.recv())
        except (RecordError, FramingError, MessageError, OSError) as error:
            logger.info("server connection ended: %s", error)
        except Exception:
            logger.exception("error in the receive thread")
        finally:
            self._disconnect()

    def _route(self, msg_type: MsgType, payload: bytes) -> None:
        """Pass one record to its waiting call or the event queue; never blocks on I/O."""
        if msg_type is MsgType.LIST:
            self._deliver(msg_type, None, decode_list_reply(payload))
        elif msg_type is MsgType.INCOMING:
            self._queue(Incoming(decode_incoming(payload)))
        elif msg_type is MsgType.DECLINE:
            other = decode_decline_notice(payload)
            if not self._deliver(msg_type, other, None):
                self._queue(Withdrawn(other))
        elif msg_type is MsgType.APPROVED:
            approval = ChatApproval(*decode_approved(payload))
            if not self._deliver(msg_type, approval.peer_id, approval):
                # Nobody will use this session, so free both users.
                threading.Thread(
                    target=self._end_unclaimed, args=(approval.sid,), daemon=True
                ).start()
        else:
            logger.warning("ignored unexpected %s from the server", msg_type.name)

    def _deliver(self, msg_type: MsgType, peer: str | None, result: Any) -> bool:
        """Complete the oldest matching waiter. Return False if there is none."""
        with self._condition:
            for waiter in self._waiters:
                if msg_type in waiter.msg_types and waiter.peer == peer:
                    self._waiters.remove(waiter)
                    waiter.result = result
                    waiter.done = True
                    self._condition.notify_all()
                    return True
            return False

    def _queue(self, event: Event) -> None:
        with self._condition:
            if not self._closed:
                self._events.append(event)
                self._condition.notify_all()

    def _end_unclaimed(self, sid: bytes) -> None:
        try:
            self.report_end(sid)
        except ServerConnectionError:
            pass

    def _disconnect(self) -> None:
        """Mark the connection closed, wake all waiting calls and shut the socket down."""
        with self._condition:
            if self._closed:
                return
            self._closed = True
            self._waiters.clear()
            if self.channel is not None:
                self._events.append(Disconnected())
            self._condition.notify_all()
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
