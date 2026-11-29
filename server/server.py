"""TCP server: one thread per client. Run with ``python -m server.server``."""

import logging
import socket
import struct
import threading
import time
from typing import Any

from common.config import DEFAULT_CONFIG_PATH, load_config
from common.constants import Endpoint, MsgType
from common.framing import FramingError
from common.handshake import HandshakeError
from common.keys import KeyLoadError, load_private_key
from common.messages import (
    MAX_LIST_USERS,
    MessageError,
    decode_accept,
    decode_chat_req,
    decode_decline_request,
    decode_end,
    decode_list_request,
    encode_approved,
    encode_decline_notice,
    encode_incoming,
    encode_list_reply,
)
from common.records import RecordChannel, RecordError
from server.login import handle_login
from server.state import StateTable

logger = logging.getLogger(__name__)

MAX_INVALID_MESSAGES = 10
ACCEPT_POLL_S = 0.2
SHUTDOWN_WAIT_S = 5.0
SEND_TIMEOUT_S = 10
KEEPALIVE_INTERVAL_S = 15
KEEPALIVE_PROBES = 4


def _shutdown(sock: socket.socket) -> None:
    """Unblock any thread reading or writing ``sock``."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def enable_keepalive(sock: socket.socket, idle_s: float) -> None:
    """Probe an idle connection so that a dead peer is eventually detected.

    Probing starts after ``idle_s`` seconds. Options the platform or socket does
    not support are skipped.
    """
    idle_option = getattr(socket, "TCP_KEEPIDLE", None)
    if idle_option is None:
        idle_option = getattr(socket, "TCP_KEEPALIVE", None)  # macOS name
    options = [
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, idle_option, max(1, int(idle_s))),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL", None), KEEPALIVE_INTERVAL_S),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPCNT", None), KEEPALIVE_PROBES),
    ]
    for level, option, value in options:
        if option is None:
            continue
        try:
            sock.setsockopt(level, option, value)
        except OSError:
            pass


def set_send_timeout(sock: socket.socket, seconds: int) -> None:
    """Make a send fail if the peer accepts no data for ``seconds``.

    Reads are unaffected. Skipped where the platform does not support it.
    """
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", seconds, 0))
    except (AttributeError, OSError):
        pass


class ChannelRegistry:
    """The record channel of each connected user. Safe to share between threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._channels: dict[str, RecordChannel] = {}

    def register(self, uid: str, channel: RecordChannel) -> None:
        """Set the channel used to reach ``uid``."""
        with self._lock:
            self._channels[uid] = channel

    def unregister(self, uid: str, channel: RecordChannel) -> None:
        """Remove ``uid``, unless it has since been given a different channel."""
        with self._lock:
            if self._channels.get(uid) is channel:
                del self._channels[uid]

    def send(self, uid: str, msg_type: MsgType, payload: bytes) -> bool:
        """Send one record to ``uid``.

        Returns False if the user has no channel or the send fails. A failed send
        also shuts the connection down, since the channel cannot be used again.
        """
        with self._lock:
            channel = self._channels.get(uid)
        if channel is None:
            return False
        try:
            channel.send(msg_type, payload)
        except (OSError, RecordError) as error:
            logger.warning("send to %s failed: %s", uid, error)
            _shutdown(channel.sock)
            return False
        return True


def _handle_message(
    uid: str,
    msg_type: MsgType,
    payload: bytes,
    channel: RecordChannel,
    state_table: StateTable,
    registry: ChannelRegistry,
) -> None:
    """Act on one record from ``uid``.

    Raises MessageError, changing nothing, for a payload or type that is not valid
    from a client.
    """
    if msg_type is MsgType.LIST:
        decode_list_request(payload)
        users = state_table.list_idle(exclude=uid)[:MAX_LIST_USERS]
        channel.send(MsgType.LIST, encode_list_reply(users))

    elif msg_type is MsgType.CHAT_REQ:
        target = decode_chat_req(payload)
        if not state_table.request_chat(uid, target):
            channel.send(MsgType.DECLINE, encode_decline_notice(target))
        elif not registry.send(target, MsgType.INCOMING, encode_incoming(uid)):
            # If the request is already gone, whatever removed it sends the notice.
            if state_table.decline_or_expire(uid, target):
                channel.send(MsgType.DECLINE, encode_decline_notice(target))

    elif msg_type is MsgType.ACCEPT:
        requester, endpoint = decode_accept(payload)
        sid = state_table.accept(requester, uid)
        if sid is None:
            channel.send(MsgType.DECLINE, encode_decline_notice(requester))
        else:
            registry.send(requester, MsgType.APPROVED, encode_approved(sid, uid, endpoint))
            channel.send(MsgType.APPROVED, encode_approved(sid, requester, endpoint))

    elif msg_type is MsgType.DECLINE:
        requester = decode_decline_request(payload)
        if state_table.decline_or_expire(requester, uid):
            registry.send(requester, MsgType.DECLINE, encode_decline_notice(uid))

    elif msg_type is MsgType.END:
        state_table.end_session(decode_end(payload), uid)

    else:
        raise MessageError(f"unexpected message type {msg_type.name}")


def _serve_records(
    uid: str,
    channel: RecordChannel,
    state_table: StateTable,
    registry: ChannelRegistry,
) -> None:
    """Process records until the connection fails or sends too many invalid ones."""
    invalid = 0
    while invalid < MAX_INVALID_MESSAGES:
        msg_type, payload = channel.recv()
        try:
            _handle_message(uid, msg_type, payload, channel, state_table, registry)
        except MessageError as error:
            invalid += 1
            logger.warning("ignored invalid message from %s: %s", uid, error)
    logger.warning("closing %s after %d invalid messages", uid, invalid)


def handle_client(
    conn: socket.socket,
    addr: Endpoint,
    state_table: StateTable,
    config: dict[str, Any],
    registry: ChannelRegistry | None = None,
    login_slots: threading.BoundedSemaphore | None = None,
) -> None:
    """Serve one client: log in, then process server-channel records.

    ``registry`` is shared by all clients so they can be sent notices.
    ``login_slots`` limits concurrent logins; the connection is closed at once if
    none is free.

    Catches and logs every error raised while serving this client, so a failure
    here never stops other handlers. Always closes ``conn``. If the login
    succeeded, marks the user OFFLINE on exit and tells the other user of any
    cancelled request.
    """
    registry = ChannelRegistry() if registry is None else registry
    uid = channel = None
    try:
        if login_slots is not None and not login_slots.acquire(blocking=False):
            logger.warning("refused %s: too many logins in progress", addr)
            return
        try:
            uid, keys = handle_login(conn, state_table, config)
        finally:
            if login_slots is not None:
                login_slots.release()
        logger.info("%s logged in from %s", uid, addr)

        channel = RecordChannel(
            conn,
            send_keys=(keys.enc_b2a, keys.mac_b2a),
            recv_keys=(keys.enc_a2b, keys.mac_a2b),
        )
        enable_keepalive(conn, config["timeouts"]["session_idle_s"])
        set_send_timeout(conn, SEND_TIMEOUT_S)
        registry.register(uid, channel)
        _serve_records(uid, channel, state_table, registry)
    except HandshakeError:
        pass  # handle_login has logged the reason
    except (RecordError, FramingError, OSError) as error:
        logger.info("connection from %s (%s) ended: %s", addr, uid, error)
    except Exception:
        logger.exception("error while serving %s (%s)", addr, uid)
    finally:
        if uid is not None:
            _log_out(uid, channel, state_table, registry)
        _shutdown(conn)
        conn.close()


def _log_out(
    uid: str,
    channel: RecordChannel | None,
    state_table: StateTable,
    registry: ChannelRegistry,
) -> None:
    try:
        cancelled = state_table.disconnect(uid)
        if channel is not None:
            registry.unregister(uid, channel)
        for requester, target in cancelled:
            other = target if requester == uid else requester
            registry.send(other, MsgType.DECLINE, encode_decline_notice(uid))
        logger.info("%s logged out", uid)
    except Exception:
        logger.exception("error while logging out %s", uid)


def _sweep_expired(
    state_table: StateTable,
    registry: ChannelRegistry,
    interval: float,
    done: threading.Event,
) -> None:
    """Every ``interval`` seconds, tell both users of each expired request."""
    while not done.wait(interval):
        try:
            for requester, target in state_table.expire_requests():
                registry.send(requester, MsgType.DECLINE, encode_decline_notice(target))
                registry.send(target, MsgType.DECLINE, encode_decline_notice(requester))
        except Exception:
            logger.exception("error while expiring requests")


def _new_state_table(config: dict[str, Any]) -> StateTable:
    path = DEFAULT_CONFIG_PATH.parent / config["keys_dir"] / "server.pem"
    try:
        host_key = load_private_key(path)
    except KeyLoadError as error:
        raise SystemExit(f"cannot start the server: {error}") from error
    return StateTable(host_key, chat_request_timeout_s=config["timeouts"]["chat_request_s"])


def run_server(
    config: dict[str, Any],
    *,
    listener: socket.socket | None = None,
    stop: threading.Event | None = None,
    state_table: StateTable | None = None,
) -> None:
    """Listen on config["server"] and start a handle_client thread per connection.

    A failure in one client's handler, or in accepting one connection, never stops
    the others. Runs until ``stop`` is set or the thread is interrupted, then
    closes the listener and every connection.

    ``listener`` is an already listening socket to use instead. Without
    ``state_table``, one is created using <keys_dir>/server.pem; SystemExit is
    raised if that key cannot be loaded.
    """
    stop = threading.Event() if stop is None else stop
    if state_table is None:
        state_table = _new_state_table(config)
    registry = ChannelRegistry()
    login_slots = threading.BoundedSemaphore(config["limits"]["max_concurrent_logins"])
    if listener is None:
        address = (config["server"]["host"], config["server"]["port"])
        listener = socket.create_server(address)  # sets SO_REUSEADDR on POSIX

    clients: dict[socket.socket, threading.Thread] = {}
    clients_lock = threading.Lock()

    def serve(conn: socket.socket, addr: Endpoint) -> None:
        try:
            handle_client(conn, addr, state_table, config, registry, login_slots)
        finally:
            with clients_lock:
                clients.pop(conn, None)

    done = threading.Event()
    sweeper = threading.Thread(
        target=_sweep_expired,
        args=(state_table, registry, config["timeouts"]["expiry_sweep_s"], done),
        daemon=True,
    )
    try:
        sweeper.start()
        listener.settimeout(ACCEPT_POLL_S)
        logger.info("listening on %s", listener.getsockname())
        while not stop.is_set():
            conn = None
            try:
                conn, addr = listener.accept()
                conn.settimeout(None)
                thread = threading.Thread(target=serve, args=(conn, addr), daemon=True)
                with clients_lock:
                    thread.start()
                    clients[conn] = thread
            except TimeoutError:
                continue
            except Exception as error:
                logger.warning("failed to accept a connection: %s", error)
                if conn is not None:
                    conn.close()
                stop.wait(ACCEPT_POLL_S)  # avoid spinning on a persistent error
    finally:
        done.set()
        listener.close()
        with clients_lock:
            remaining = dict(clients)
        for conn in remaining:
            _shutdown(conn)
        deadline = time.monotonic() + SHUTDOWN_WAIT_S
        for thread in remaining.values():
            thread.join(max(0.0, deadline - time.monotonic()))


def main() -> None:
    """Load the configuration and run the server."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    try:
        run_server(load_config())
    except KeyboardInterrupt:
        logger.info("server stopped")


if __name__ == "__main__":
    main()
