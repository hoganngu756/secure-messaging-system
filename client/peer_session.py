"""Direct, authenticated and encrypted session between two clients.

Handshake, after the server has given both clients the same SID. A is the
initiator, B the responder; each message is one frame (common/framing.py):

  1. A -> B: KE1 = pack_fields("KE1", sid, A, B, N_a, X)
  2. B -> A: KE2 = pack_fields("KE2", N_b, Y, Sig_B("peer-KE2", T))
  3. A -> B: KE3 = pack_fields("KE3", Sig_A("peer-KE3", T),
                               HMAC(mac_a2b, "confirm-A" || T))
  4. B -> A: HMAC(mac_b2a, "confirm-B" || T)

where T = sid, A, B, N_a, N_b, X, Y and the keys are
derive_session_keys(g^(xy), sid, N_a, N_b). Both signatures cover the SID and
both identities, so the key belongs to this pair and this logical session.
RSA only signs; the secret comes from Diffie-Hellman and the server never sees it.

After the handshake both sides switch the same TCP connection to records
(common/records.py) at epoch 0. The responder owns the session's exposed
endpoint: it keeps listening there, scores the traffic it sees and moves the
session to a new endpoint on a schedule or when the risk is high
(client/mtd/migration.py).
"""

import hmac
import logging
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from client.mtd.migration import EndpointGuard, Migrator, MigrationError
from client.mtd.monitor import RiskMonitor
from client.mtd.pool import EndpointPool
from common import handshake, kdf, prng
from common.constants import (
    DH_G,
    DH_P,
    DH_VALUE_LEN,
    MAX_SIGNATURE_LEN,
    NONCE_LEN,
    SID_LEN,
    Endpoint,
    MsgType,
    SessionState,
)
from common.encoding import EncodingError, pack_fields, unpack_fields
from common.framing import DeadlineSocket, FramingError, recv_frame, send_frame
from common.handshake import HandshakeError
from common.kdf import SessionKeys
from common.keys import KeyLoadError, load_public_key
from common.records import RecordChannel, RecordError

logger = logging.getLogger(__name__)

MAX_HANDSHAKE_FRAME = 4096
ATTEMPT_TIMEOUT_S = 10.0
"""Longest a single handshake attempt may take, within the handshake window."""
ACCEPT_POLL_S = 0.2
CLOSE_SEND_TIMEOUT_S = 1.0
SEND_WAIT_MARGIN_S = 2.0

_LABEL_KE1, _LABEL_KE2, _LABEL_KE3 = b"KE1", b"KE2", b"KE3"
_SIG_KE2, _SIG_KE3 = b"peer-KE2", b"peer-KE3"
_CONFIRM_A, _CONFIRM_B = b"confirm-A", b"confirm-B"

_used_sids: set[bytes] = set()
_used_lock = threading.Lock()


def _sid_used(sid: bytes) -> bool:
    with _used_lock:
        return sid in _used_sids


def _mark_sid_used(sid: bytes) -> bool:
    """Mark ``sid`` used; return False if it already was."""
    with _used_lock:
        if sid in _used_sids:
            return False
        _used_sids.add(sid)
        return True


def _recv_fields(sock: socket.socket, deadline: float, count: int) -> list[bytes]:
    fields = unpack_fields(recv_frame(DeadlineSocket(sock, deadline), MAX_HANDSHAKE_FRAME))
    if len(fields) != count:
        raise HandshakeError(f"expected {count} fields, got {len(fields)}")
    return fields


def _dh_value(field: bytes) -> int:
    if len(field) != DH_VALUE_LEN:
        raise HandshakeError("DH value has the wrong length")
    value = int.from_bytes(field, "big")
    handshake.check_dh_value(value, DH_P)
    return value


_HANDSHAKE_ERRORS = (HandshakeError, FramingError, EncodingError, KeyLoadError, OSError,
                     UnicodeError, ValueError)


class PeerSession:
    """One session with one peer, identified by a server-approved SID.

    send() and recv() may run on different threads, and close() may be called
    from any thread at any time. recv() is the only reader of the connection;
    it handles migration records itself and returns only DATA and CLOSE.
    """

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
        self.notify: Callable[[str], None] | None = None
        """Optional callback for status lines (the CLI sets it)."""

        self.role: str | None = None  # "a" (initiator) or "b" (responder)
        self.keys: SessionKeys | None = None
        self.epoch = 0
        self.endpoint: Endpoint | None = None
        self.sock: socket.socket | None = None
        self.channel: RecordChannel | None = None

        mtd = config.get("mtd", {})
        self.pool = EndpointPool.from_config(config) if "endpoint_pool" in mtd else EndpointPool([])
        self.monitor = RiskMonitor(config)
        self.migrator = Migrator(self, self.pool, config)
        self.guard: EndpointGuard | None = None

        self._closed = threading.Event()
        self._lock = threading.Lock()  # guards sock, channel, epoch, keys, guard, _switching
        self._can_send = threading.Condition(self._lock)
        self._switching = False
        self._attempt_sock: socket.socket | None = None

    # Handshake

    def connect_as_initiator(self, endpoint: Endpoint) -> None:
        """Connect to the responder and run the signed DH handshake.

        Sets state to ESTABLISHED after the peer's key confirmation verifies.
        Raises HandshakeError and sets state to CLOSED on failure.
        """
        self.role = "a"
        window = self.config["timeouts"]["handshake_window_s"]
        deadline = time.monotonic() + min(window, ATTEMPT_TIMEOUT_S)
        sock = None
        try:
            peer_key = load_public_key(self.config["keys_dir"], self.peer_id)
            sock = socket.create_connection(endpoint, timeout=ATTEMPT_TIMEOUT_S)
            self._attempt_sock = sock
            if self._closed.is_set():
                raise HandshakeError("session closed")
            keys = self._run_initiator(sock, peer_key, deadline)
        except _HANDSHAKE_ERRORS as error:
            self._fail(sock)
            if isinstance(error, HandshakeError):
                raise
            raise HandshakeError(f"handshake failed: {type(error).__name__}: {error}") from error
        self._establish(sock, keys, endpoint)

    def _run_initiator(self, sock: socket.socket, peer_key: Any, deadline: float) -> SessionKeys:
        a, b = self.my_id.encode("ascii"), self.peer_id.encode("ascii")
        n_a = prng.new_nonce(self.private_key)
        x = prng.new_dh_exponent(DH_P, self.private_key)
        x_bytes = handshake.dh_public(DH_G, DH_P, x).to_bytes(DH_VALUE_LEN, "big")
        sock.settimeout(ATTEMPT_TIMEOUT_S)
        send_frame(sock, pack_fields(_LABEL_KE1, self.sid, a, b, n_a, x_bytes))

        label, n_b, y_bytes, signature = _recv_fields(sock, deadline, 4)
        if label != _LABEL_KE2 or len(n_b) != NONCE_LEN or len(signature) > MAX_SIGNATURE_LEN:
            raise HandshakeError("malformed KE2")
        y = _dh_value(y_bytes)
        transcript = (self.sid, a, b, n_a, n_b, x_bytes, y_bytes)
        handshake.verify(peer_key, signature, _SIG_KE2, *transcript)

        shared = pow(y, x, DH_P).to_bytes(DH_VALUE_LEN, "big")
        keys = kdf.derive_session_keys(shared, self.sid, n_a, n_b)
        packed = pack_fields(*transcript)
        my_signature = handshake.sign(self.private_key, _SIG_KE3, *transcript)
        confirm_a = handshake.key_confirmation(keys.mac_a2b, _CONFIRM_A + packed)
        send_frame(sock, pack_fields(_LABEL_KE3, my_signature, confirm_a))

        received = recv_frame(DeadlineSocket(sock, deadline), MAX_HANDSHAKE_FRAME)
        expected = handshake.key_confirmation(keys.mac_b2a, _CONFIRM_B + packed)
        if not hmac.compare_digest(received, expected):
            raise HandshakeError("wrong key confirmation from the peer")
        return keys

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
        self.role = "b"
        window_end = time.monotonic() + self.config["timeouts"]["handshake_window_s"]
        try:
            peer_key = load_public_key(self.config["keys_dir"], self.peer_id)
        except KeyLoadError as error:
            self._fail(None)
            raise HandshakeError(f"no key for {self.peer_id}: {error}") from error
        last_error = "no initiator connected"
        while not self._closed.is_set() and time.monotonic() < window_end:
            try:
                listener.settimeout(ACCEPT_POLL_S)
                sock, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError as error:
                last_error = f"listener failed: {error}"
                break
            self._attempt_sock = sock
            deadline = min(window_end, time.monotonic() + ATTEMPT_TIMEOUT_S)
            try:
                keys = self._run_responder(sock, peer_key, deadline)
            except _HANDSHAKE_ERRORS as error:
                last_error = f"{type(error).__name__}: {error}"
                logger.info("rejected a handshake attempt: %s", last_error)
                self.monitor.record("failed_checks", 1)
                sock.close()
                continue
            self._establish(sock, keys, listener.getsockname()[:2], listener)
            return
        self._fail(None)
        raise HandshakeError(f"no valid handshake within the window ({last_error})")

    def _run_responder(self, sock: socket.socket, peer_key: Any, deadline: float) -> SessionKeys:
        a, b = self.peer_id.encode("ascii"), self.my_id.encode("ascii")
        label, sid, a_field, b_field, n_a, x_bytes = _recv_fields(sock, deadline, 6)
        # 1. The SID and the pair must be the ones the server approved, and unused.
        if label != _LABEL_KE1 or len(sid) != SID_LEN or len(n_a) != NONCE_LEN:
            raise HandshakeError("malformed KE1")
        if not hmac.compare_digest(sid, self.sid) or a_field != a or b_field != b:
            raise HandshakeError("KE1 is not for the session the server approved")
        if _sid_used(sid):
            raise HandshakeError("SID already used")
        # 2. Range-check the DH value before using it.
        x = _dh_value(x_bytes)

        n_b = prng.new_nonce(self.private_key)
        y = prng.new_dh_exponent(DH_P, self.private_key)
        y_bytes = handshake.dh_public(DH_G, DH_P, y).to_bytes(DH_VALUE_LEN, "big")
        transcript = (self.sid, a, b, n_a, n_b, x_bytes, y_bytes)
        signature = handshake.sign(self.private_key, _SIG_KE2, *transcript)
        sock.settimeout(ATTEMPT_TIMEOUT_S)
        send_frame(sock, pack_fields(_LABEL_KE2, n_b, y_bytes, signature))

        label, peer_signature, confirm_a = _recv_fields(sock, deadline, 3)
        if label != _LABEL_KE3 or len(peer_signature) > MAX_SIGNATURE_LEN:
            raise HandshakeError("malformed KE3")
        handshake.verify(peer_key, peer_signature, _SIG_KE3, *transcript)

        # 3. Key confirmation, in both directions.
        shared = pow(x, y, DH_P).to_bytes(DH_VALUE_LEN, "big")
        keys = kdf.derive_session_keys(shared, self.sid, n_a, n_b)
        packed = pack_fields(*transcript)
        expected = handshake.key_confirmation(keys.mac_a2b, _CONFIRM_A + packed)
        if not hmac.compare_digest(confirm_a, expected):
            raise HandshakeError("wrong key confirmation from the peer")
        # 4. Only now is the SID used up.
        if not _mark_sid_used(self.sid):
            raise HandshakeError("SID already used")
        send_frame(sock, handshake.key_confirmation(keys.mac_b2a, _CONFIRM_B + packed))
        return keys

    def _fail(self, sock: socket.socket | None) -> None:
        if sock is not None:
            sock.close()
        self.state = SessionState.CLOSED

    def _establish(
        self,
        sock: socket.socket,
        keys: SessionKeys,
        endpoint: Endpoint,
        listener: socket.socket | None = None,
    ) -> None:
        sock.settimeout(None)
        with self._lock:
            if self._closed.is_set():
                sock.close()
                self.state = SessionState.CLOSED
                raise HandshakeError("session closed during the handshake")
            self.keys = keys
            self.sock = sock
            self.endpoint = endpoint
            self.channel = self._new_channel(sock, 0)
            self.state = SessionState.ESTABLISHED
            self._attempt_sock = None
        if self.role == "b" and listener is not None and self.config["mtd"].get("enabled", True):
            # The CLI closes its listener once we return; a duplicate keeps the
            # endpoint open so this side can watch it and accept migrations.
            self.guard = EndpointGuard(listener.dup(), self)
            self.guard.start()
            self.migrator.start()
            self._say(f"[mtd] chat endpoint {endpoint[0]}:{endpoint[1]} (epoch 0)")

    # Records

    def _new_channel(self, sock: socket.socket, epoch: int, keys: SessionKeys | None = None,
                     ) -> RecordChannel:
        keys = keys or self.keys
        a2b, b2a = (keys.enc_a2b, keys.mac_a2b), (keys.enc_b2a, keys.mac_b2a)
        send_keys, recv_keys = (a2b, b2a) if self.role == "a" else (b2a, a2b)
        return RecordChannel(sock, send_keys=send_keys, recv_keys=recv_keys, epoch=epoch)

    def send(self, plaintext: bytes, msg_type: MsgType = MsgType.DATA) -> None:
        """Seal and send one record, then advance the send sequence number.

        Waits while a migration is switching endpoints, so no record is sent on
        a connection that is about to close.
        """
        wait = self.config["timeouts"]["migration_attempt_s"] + SEND_WAIT_MARGIN_S
        with self._can_send:
            if not self._can_send.wait_for(
                lambda: not self._switching or self._closed.is_set(), wait
            ):
                raise RecordError("migration did not finish")
            if self._closed.is_set() or self.channel is None:
                raise RecordError("session is closed")
            channel = self.channel
            # Sent under the lock so it cannot interleave with a channel switch.
            channel.send(msg_type, plaintext)

    def _send_control(self, channel: RecordChannel, msg_type: MsgType, payload: bytes) -> None:
        """Send a migration record on ``channel``, ignoring the switching gate."""
        channel.send(msg_type, payload)

    def recv(self) -> tuple[MsgType, bytes]:
        """Receive and open the next record, returning (msg_type, plaintext).

        A record that fails verification is rejected with RecordError and does
        not advance the receive sequence number; the connection is then unusable
        and the caller ends the session. Migration records are handled here and
        never returned.
        """
        while True:
            with self._lock:
                channel = self.channel
            if channel is None or self._closed.is_set():
                raise RecordError("session is closed")
            try:
                msg_type, payload = channel.recv()
            except Exception as error:
                with self._lock:
                    replaced = self.channel is not channel
                if replaced and not self._closed.is_set():
                    continue  # the old connection was closed by a migration
                if isinstance(error, RecordError):
                    self.monitor.record("failed_checks", 1)
                raise
            if msg_type is MsgType.DATA:
                self.monitor.record("message_rate", 1)
                return msg_type, payload
            if msg_type is MsgType.CLOSE:
                self.state = SessionState.CLOSED
                return msg_type, payload
            try:
                if msg_type is MsgType.MIG_REQ:
                    self.migrator.handle_mig_req(payload)
                elif msg_type is MsgType.MIG_ACK:
                    self.migrator.handle_mig_ack(payload)
                else:
                    raise MigrationError(f"unexpected {msg_type.name} on the session")
            except MigrationError as error:
                logger.info("migration message rejected: %s", error)
                self.monitor.record("failed_checks", 1)

    # Used by the migrator

    def begin_switch(self) -> None:
        """Stop application sends until end_switch()."""
        with self._lock:
            self._switching = True

    def end_switch(self) -> None:
        with self._can_send:
            self._switching = False
            self._can_send.notify_all()

    def switch_to(self, sock: socket.socket, channel: RecordChannel, keys: SessionKeys,
                  endpoint: Endpoint, guard: "EndpointGuard | None") -> None:
        """Make ``channel`` the session's connection and close the old one."""
        with self._can_send:
            old_sock, old_guard = self.sock, self.guard
            self.sock, self.channel, self.keys = sock, channel, keys
            self.epoch, self.endpoint = channel.epoch, endpoint
            if guard is not None:
                self.guard = guard
            self._switching = False
            self._can_send.notify_all()
        sock.settimeout(None)
        for old in (old_sock,):
            if old is not None and old is not sock:
                _shutdown(old)
        if guard is not None and old_guard is not None and old_guard is not guard:
            old_guard.close()

    def current(self) -> tuple[RecordChannel, SessionKeys, int, Endpoint | None]:
        with self._lock:
            return self.channel, self.keys, self.epoch, self.endpoint

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def _say(self, message: str) -> None:
        logger.info(message)
        if self.notify is not None:
            try:
                self.notify(message)
            except Exception:
                logger.exception("notify callback failed")

    # Ending

    def close(self) -> None:
        """Send CLOSE if possible, close the socket and set state to CLOSED."""
        if self._closed.is_set():
            return
        with self._lock:
            channel, sock = self.channel, self.sock
            established = self.state in (SessionState.ESTABLISHED, SessionState.MIGRATING)
        if established and channel is not None and sock is not None:
            try:
                sock.settimeout(CLOSE_SEND_TIMEOUT_S)
                channel.send(MsgType.CLOSE, b"")
            except (OSError, RecordError):
                pass
        with self._can_send:
            self._closed.set()
            self.state = SessionState.CLOSED
            self._can_send.notify_all()
        self.migrator.stop()
        for target in (sock, self._attempt_sock):
            if target is not None:
                _shutdown(target)
        if self.guard is not None:
            self.guard.close()


def _shutdown(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()
