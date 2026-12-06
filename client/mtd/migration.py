"""Moving an established session to a new endpoint."""

import hmac
import logging
import queue
import select
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from client.mtd.monitor import level
from client.mtd.pool import EndpointPool
from common import handshake, kdf, prng
from common.constants import (
    HEADER_FORMAT, HEADER_LEN, NONCE_LEN, TAG_LEN, Endpoint, MsgType, SessionState,
)
from common.encoding import EncodingError, pack_fields, unpack_fields
from common.framing import DeadlineSocket, FramingError, recv_exactly
from common.kdf import SessionKeys
from common.records import RecordChannel, RecordError, open_record

if TYPE_CHECKING:
    from client.peer_session import PeerSession

logger = logging.getLogger(__name__)

EPOCH_LEN = 4
PORT_LEN = 2
FIRST_RECORD_S = 2.0
MAX_FIRST_RECORD = 256
ACCEPT_POLL_S = 0.2
_RESUME, _RESUME_OK = b"resume", b"resume-ok"


class MigrationError(Exception):
    """Raised when a migration attempt fails."""


def _epoch_bytes(epoch: int) -> bytes:
    return epoch.to_bytes(EPOCH_LEN, "big")


def encode_mig_req(epoch: int, endpoint: Endpoint, nonce: bytes) -> bytes:
    host, port = endpoint
    return pack_fields(_epoch_bytes(epoch), host.encode("ascii"), port.to_bytes(PORT_LEN, "big"),
                       nonce)


def decode_mig_req(payload: bytes) -> tuple[int, Endpoint, bytes]:
    try:
        epoch, host, port, nonce = unpack_fields(payload)
        if len(epoch) != EPOCH_LEN or len(port) != PORT_LEN or len(nonce) != NONCE_LEN:
            raise MigrationError("malformed MIG_REQ")
        endpoint = (host.decode("ascii"), int.from_bytes(port, "big"))
        return int.from_bytes(epoch, "big"), endpoint, nonce
    except (ValueError, EncodingError, UnicodeError) as error:
        raise MigrationError(f"malformed MIG_REQ: {error}") from error


def encode_mig_ack(epoch: int, nonce: bytes) -> bytes:
    return pack_fields(_epoch_bytes(epoch), nonce)


def decode_mig_ack(payload: bytes) -> tuple[int, bytes]:
    try:
        epoch, nonce = unpack_fields(payload)
    except (ValueError, EncodingError) as error:
        raise MigrationError(f"malformed MIG_ACK: {error}") from error
    if len(epoch) != EPOCH_LEN or len(nonce) != NONCE_LEN:
        raise MigrationError("malformed MIG_ACK")
    return int.from_bytes(epoch, "big"), nonce


def next_keys(keys: SessionKeys, sid: bytes, epoch: int, n_1: bytes, n_2: bytes) -> SessionKeys:
    return kdf.derive_session_keys(kdf.ratchet(keys.migration, epoch, n_1, n_2), sid, n_1, n_2)


def resume_proof(keys: SessionKeys, label: bytes, sid: bytes, epoch: int, n_1: bytes,
                 n_2: bytes) -> bytes:
    return handshake.key_confirmation(
        keys.migration, pack_fields(label, sid, _epoch_bytes(epoch), n_1, n_2)
    )


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise MigrationError("migration deadline expired")
    return remaining


def _send_until(channel: RecordChannel, msg_type: MsgType, payload: bytes,
                deadline: float) -> None:
    # bound a migration send by the attempt deadline without touching the socket timeout
    try:
        _, writable, _ = select.select([], [channel.sock], [], _remaining(deadline))
    except (OSError, ValueError) as error:
        raise MigrationError("channel closed during migration") from error
    if not writable:
        raise MigrationError("migration deadline expired")
    channel.send(msg_type, payload)


def _send_decision(channel: RecordChannel, epoch: int, nonce: bytes, decision: bytes,
                   deadline: float) -> None:
    _send_until(channel, MsgType.MIG_ACK, pack_fields(_epoch_bytes(epoch), nonce, decision),
                deadline)


def _check_candidate(sock: socket.socket) -> None:
    # reject a failed replacement before committing
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        if readable:
            raise MigrationError("replacement closed or sent data before commit")
        sock.settimeout(None)
    except (OSError, ValueError) as error:
        raise MigrationError("replacement closed before commit") from error


def _recv_decision(channel: RecordChannel, epoch: int, nonce: bytes, deadline: float,
                   pending: "_Pending | None" = None) -> bytes:
    # wait without consuming an incomplete original-channel record
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or (pending is not None and pending.done.is_set()):
            raise MigrationError("migration deadline expired")
        try:
            readable, _, _ = select.select([channel.sock], [], [], min(remaining, 0.02))
        except (OSError, ValueError) as error:
            raise MigrationError("original channel closed during migration") from error
        if not readable:
            continue
        header = channel.sock.recv(HEADER_LEN, socket.MSG_PEEK)
        if not header:
            raise FramingError("original channel closed during migration")
        if len(header) == HEADER_LEN:
            msg_type, _, _, length = struct.unpack(HEADER_FORMAT, header)
            if msg_type != MsgType.MIG_ACK or length > MAX_FIRST_RECORD:
                raise MigrationError("handoff decision was not received")
            record = channel.sock.recv(HEADER_LEN + length + TAG_LEN, socket.MSG_PEEK)
            if len(record) == HEADER_LEN + length + TAG_LEN:
                _, payload = channel.recv()
                try:
                    received_epoch, received_nonce, decision = unpack_fields(payload)
                except (ValueError, EncodingError) as error:
                    raise MigrationError("malformed handoff decision") from error
                if (received_epoch != _epoch_bytes(epoch)
                        or not hmac.compare_digest(received_nonce, nonce)):
                    raise MigrationError("handoff decision is for another attempt")
                return decision
        time.sleep(min(0.01, remaining))


@dataclass(eq=False)
class _Pending:

    epoch: int
    endpoint: Endpoint
    n_1: bytes
    deadline: float
    keys: SessionKeys | None = None
    n_2: bytes = b""
    keys_ready: threading.Event = field(default_factory=threading.Event)
    arrived: "queue.Queue[tuple[socket.socket, RecordChannel]]" = field(default_factory=queue.Queue)
    done: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    status: str = "waiting"
    guard: "EndpointGuard | None" = None
    candidate: socket.socket | None = None


class EndpointGuard:
    """Watches the exposed chat endpoint and accepts only a valid RESUME."""

    def __init__(self, listener: socket.socket, session: "PeerSession",
                 pending: _Pending | None = None) -> None:
        self.listener = listener
        self.session = session
        self.pending = pending
        self.endpoint: Endpoint = listener.getsockname()[:2]
        self.max_open = int(session.config["mtd"]["max_unauthenticated"])
        self._open = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def open_count(self) -> int:
        with self._lock:
            return self._open

    def close(self) -> None:
        self._stop.set()
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.listener.close()
        except OSError:
            pass

    def _accept(self) -> None:
        monitor = self.session.monitor
        while not self._stop.is_set():
            try:
                self.listener.settimeout(ACCEPT_POLL_S)
                sock, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            monitor.record("new_connections", 1)
            with self._lock:
                full = self._open >= self.max_open
                if not full:
                    self._open += 1
            if full:
                monitor.record("failed_checks", 1)
                sock.close()
                continue
            threading.Thread(target=self._handle, args=(sock,), daemon=True).start()

    def _handle(self, sock: socket.socket) -> None:
        accepted = False
        try:
            accepted = self._try_resume(sock)
        except (OSError, FramingError, RecordError, EncodingError, MigrationError) as error:
            logger.info("rejected a connection at %s: %s", self.endpoint, error)
        finally:
            with self._lock:
                self._open -= 1
            if not accepted:
                self.session.monitor.record("failed_checks", 1)
                sock.close()

    def _try_resume(self, sock: socket.socket) -> bool:
        deadline = time.monotonic() + FIRST_RECORD_S
        reader = DeadlineSocket(sock, deadline)
        header = recv_exactly(reader, HEADER_LEN)
        length = struct.unpack(HEADER_FORMAT, header)[-1]
        if length > MAX_FIRST_RECORD:
            raise MigrationError("first record is too long")
        record = header + recv_exactly(reader, length + TAG_LEN)
        pending = self.pending
        if pending is None:
            raise MigrationError("no migration is pending at this endpoint")
        if not pending.keys_ready.wait(max(0.0, deadline - time.monotonic())):
            raise MigrationError("migration keys are not ready")
        session = self.session
        channel = session._new_channel(sock, pending.epoch, pending.keys)
        enc, mac = channel._recv_keys
        msg_type, payload = open_record(enc, mac, record, pending.epoch, 0)
        expected = resume_proof(pending.keys, _RESUME, session.sid, pending.epoch,
                                pending.n_1, pending.n_2)
        if msg_type is not MsgType.RESUME or not hmac.compare_digest(payload, expected):
            raise MigrationError("not a valid RESUME")
        channel.recv_seq = 1
        with pending.lock:
            if (pending.status != "waiting" or self._stop.is_set()
                    or time.monotonic() >= pending.deadline):
                raise MigrationError("migration is no longer pending")
            pending.status = "completing"
            pending.arrived.put((sock, channel))
        return True


class Migrator:
    """Runs endpoint migrations for one session.

    Protocol, started by one side while the session is ESTABLISHED:
      1. Send MIG_REQ(e+1, E', nonce) inside the session, where E' is a new
         endpoint the sender is listening on.
      2. The peer replies MIG_ACK with its own nonce.
      3. Both ratchet K(e+1) = HMAC(K(e), epoch, both nonces).
      4. The peer connects to E' and sends RESUME (an HMAC proof of K(e+1)).
      5. The sender verifies it and replies RESUME_OK.
      6. Over the old channel, the peer sends ready and the sender replies
         commit; both then switch to the new endpoint and epoch.

    If the attempt does not complete within 5 s (migration_attempt_s), the old
    endpoint and epoch are left unchanged.
    """

    def __init__(self, session: "PeerSession", pool: EndpointPool, config: dict[str, Any]) -> None:
        self.session = session
        self.pool = pool
        self.config = config
        mtd = config["mtd"]
        self.cooldown_s = float(mtd["cooldown_s"])
        self.max_per_minute = int(mtd["max_migrations_per_minute"])
        self.attempt_s = float(config["timeouts"]["migration_attempt_s"])
        self._attempts: deque[float] = deque()
        self._lock = threading.Lock()
        self._pending: _Pending | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # migration control

    def allowed_now(self) -> bool:
        """Return True if rate limits permit a migration now.

        Requires a 10 s cooldown since the last attempt and fewer than
        max_migrations_per_minute in the past 60 s.
        """
        now = time.monotonic()
        with self._lock:
            while self._attempts and now - self._attempts[0] >= 60:
                self._attempts.popleft()
            if self._attempts and now - self._attempts[-1] < self.cooldown_s:
                return False
            return len(self._attempts) < self.max_per_minute

    def _note_attempt(self) -> None:
        with self._lock:
            self._attempts.append(time.monotonic())

    def migrate(self, reason: str = "requested") -> bool:
        """Start a migration. Return True if the session moved.

        Returns False without sending anything if allowed_now() is False, and
        False with the old endpoint and epoch intact if the attempt fails.
        """
        session = self.session
        if session.closed or session.state is not SessionState.ESTABLISHED:
            return False
        if not self.allowed_now():
            return False
        self._note_attempt()
        deadline = time.monotonic() + self.attempt_s
        channel, keys, epoch, current = session.current()
        listener, endpoint = self._listen(exclude=current)
        if listener is None:
            logger.warning("migration skipped: no endpoint in the pool could be bound")
            return False

        pending = _Pending(epoch + 1, endpoint, prng.new_nonce(session.private_key),
                           deadline)
        guard = EndpointGuard(listener, session, pending)
        pending.guard = guard
        guard.start()
        self._pending = pending
        try:
            session.begin_switch()
            _send_until(channel, MsgType.MIG_REQ,
                        encode_mig_req(pending.epoch, endpoint, pending.n_1), deadline)
        except (OSError, RecordError, MigrationError) as error:
            logger.info("could not send MIG_REQ: %s", error)
            self._abandon(pending, guard)
            return False

        pending.done.wait(max(0.0, pending.deadline - time.monotonic()))
        with pending.lock:
            succeeded = pending.status == "done"
        if not succeeded and self._abandon(pending, guard):
            session._say(f"[mtd] migration ({reason}) failed; staying at epoch {epoch}")
            return False
        session._say(
            f"[mtd] moved ({reason}) to {endpoint[0]}:{endpoint[1]}, epoch {pending.epoch}; "
            f"{current[0]}:{current[1]} closed" if current else
            f"[mtd] moved ({reason}) to {endpoint[0]}:{endpoint[1]}, epoch {pending.epoch}"
        )
        return True

    def _listen(self, exclude: Endpoint | None) -> tuple[socket.socket | None, Endpoint]:
        random_bytes = lambda n: prng.whitened_bytes(n, self.session.private_key)
        candidates = EndpointPool([endpoint for endpoint in self.pool.endpoints
                                   if endpoint != exclude])
        while candidates.endpoints:
            endpoint = candidates.pick(random_bytes=random_bytes)
            try:
                return socket.create_server(endpoint), endpoint
            except OSError:
                candidates.endpoints.remove(endpoint)
        return None, ("", 0)

    def _abandon(self, pending: _Pending, guard: EndpointGuard) -> bool:
        with pending.lock:
            if pending.status == "done":
                return False
            pending.status = "failed"
            if pending.candidate is not None:
                try:
                    pending.candidate.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                pending.candidate.close()
        pending.done.set()
        guard.close()
        while True:
            try:
                pending.arrived.get_nowait()[0].close()
            except queue.Empty:
                break
        if self._pending is pending:
            self._pending = None
        self.session.end_switch()
        return True

    def handle_mig_ack(self, payload: bytes) -> None:
        epoch, n_2 = decode_mig_ack(payload)
        pending = self._pending
        if pending is None or epoch != pending.epoch:
            raise MigrationError("MIG_ACK for no pending migration")
        session = self.session
        original, keys, _, _ = session.current()
        with pending.lock:
            if pending.status != "waiting":
                raise MigrationError("MIG_ACK arrived too late")
            pending.n_2 = n_2
            pending.keys = next_keys(keys, session.sid, epoch, pending.n_1, n_2)
            pending.keys_ready.set()
        try:
            wait = max(0.0, pending.deadline - time.monotonic())
            sock, channel = pending.arrived.get(timeout=wait)
        except queue.Empty:
            raise MigrationError("no RESUME arrived at the new endpoint") from None
        with pending.lock:
            if pending.status != "completing":
                sock.close()
                raise MigrationError("RESUME arrived after the attempt was abandoned")
            pending.candidate = sock
        try:
            _send_until(channel, MsgType.RESUME_OK, resume_proof(
                pending.keys, _RESUME_OK, session.sid, epoch, pending.n_1, n_2),
                pending.deadline)
            if _recv_decision(original, epoch, n_2, pending.deadline, pending) != b"ready":
                raise MigrationError("peer abandoned the replacement connection")
            with pending.lock:
                if pending.status != "completing":
                    raise MigrationError("migration was abandoned before commit")
                _check_candidate(sock)
                _send_decision(original, epoch, n_2, b"commit", pending.deadline)
                new_guard = pending.guard
                if new_guard is not None:
                    new_guard.pending = None
                session.switch_to(sock, channel, pending.keys, pending.endpoint, new_guard)
                pending.status = "done"
        except (OSError, RecordError, FramingError, MigrationError) as error:
            sock.close()
            with pending.lock:
                if pending.status != "done":
                    pending.status = "failed"
            pending.done.set()
            raise MigrationError(f"migration handoff failed: {error}") from error
        self._pending = None
        pending.done.set()

    def handle_mig_req(self, payload: bytes) -> None:
        """Act on a received MIG_REQ: validate, ACK, ratchet, connect and RESUME.

        Rejects a request whose epoch is not current + 1, whose endpoint is not
        in the pool, or that arrives when migration is not allowed. On failure
        or timeout the old endpoint and epoch are kept.
        """
        epoch, endpoint, n_1 = decode_mig_req(payload)
        session = self.session
        channel, keys, current_epoch, current = session.current()
        if epoch != current_epoch + 1:
            raise MigrationError(f"MIG_REQ for epoch {epoch}, expected {current_epoch + 1}")
        if endpoint not in self.pool or endpoint == current:
            raise MigrationError("MIG_REQ names an endpoint outside the pool")
        if self._pending is not None or not self.allowed_now():
            raise MigrationError("migration not allowed now")
        self._note_attempt()

        n_2 = prng.new_nonce(session.private_key)
        new_keys = next_keys(keys, session.sid, epoch, n_1, n_2)
        deadline = time.monotonic() + self.attempt_s
        sock = None
        try:
            session.begin_switch()
            _send_until(channel, MsgType.MIG_ACK, encode_mig_ack(epoch, n_2), deadline)
            sock = socket.create_connection(endpoint, timeout=_remaining(deadline))
            new_channel = session._new_channel(sock, epoch, new_keys)
            _send_until(new_channel, MsgType.RESUME, resume_proof(
                new_keys, _RESUME, session.sid, epoch, n_1, n_2), deadline)
            sock.settimeout(_remaining(deadline))
            msg_type, proof = new_channel.recv()
            expected = resume_proof(new_keys, _RESUME_OK, session.sid, epoch, n_1, n_2)
            if msg_type is not MsgType.RESUME_OK or not hmac.compare_digest(proof, expected):
                raise MigrationError("bad RESUME_OK")
            _check_candidate(sock)
            _send_decision(channel, epoch, n_2, b"ready", deadline)
            if _recv_decision(channel, epoch, n_2, deadline) != b"commit":
                raise MigrationError("peer abandoned the migration")
        except (OSError, RecordError, FramingError, MigrationError) as error:
            if sock is not None:
                sock.close()
            try:
                _send_decision(channel, epoch, n_2, b"abort", deadline)
            except (OSError, RecordError, MigrationError):
                pass
            session.end_switch()
            raise MigrationError(f"migration to epoch {epoch} failed: {error}") from error
        session.switch_to(sock, new_channel, new_keys, endpoint, None)
        session._say(f"[mtd] {session.peer_id} moved the chat to a new endpoint (epoch {epoch})")

    # migration scheduling

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._schedule, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        pending = self._pending
        if pending is not None:
            with pending.lock:
                if pending.status == "waiting":
                    pending.status = "failed"
            pending.done.set()

    def _interval(self) -> float:
        mtd = self.config["mtd"]
        base = float(mtd["migration_interval_s"])
        jitter = float(mtd["migration_jitter_s"])
        fraction = int.from_bytes(prng.whitened_bytes(4, self.session.private_key), "big") / 2**32
        return max(1.0, base + (2 * fraction - 1) * jitter)

    def _schedule(self) -> None:
        session = self.session
        monitor = session.monitor
        window = float(self.config["risk"]["window_s"])
        base = float(self.config["mtd"]["migration_interval_s"])
        last_move = time.monotonic()
        due = last_move + self._interval()
        previous_level = "normal"
        while not self._stop.wait(window):
            if session.closed:
                return
            guard = session.guard
            if guard is not None:
                open_now = guard.open_count()
                monitor.record("unfinished_handshakes", open_now)
                monitor.record("accept_queue_fill", open_now / max(guard.max_open, 1))
            risk = monitor.end_window()
            current_level = level(risk, self.config)
            if current_level != previous_level:
                values = ", ".join(f"{k}={v:g}" for k, v in monitor.last_values.items() if v)
                session._say(f"[mtd] risk {risk:.2f} ({current_level})"
                             + (f": {values}" if values else ""))
                previous_level = current_level
            now = time.monotonic()
            if monitor.should_migrate():
                reason = "high risk"
            elif now >= due:
                reason = "scheduled"
            elif current_level == "elevated" and now - last_move >= base / 4:
                reason = "elevated risk"
            else:
                continue
            if session.state is not SessionState.ESTABLISHED or not self.allowed_now():
                continue
            if self.migrate(reason):
                last_move = time.monotonic()
                due = last_move + self._interval()
                monitor.reset_recent()
