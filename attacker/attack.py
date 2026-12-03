"""Demonstration attacks, for use only against our own local deployment.

Run with ``python -m attacker.attack <command> --target host:port``.
"""

import argparse
import io
import re
import selectors
import socket
import sys
import threading
import time
import types
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from attacker import peer_attacks
from client.server_conn import ServerConnection
from common.config import DEFAULT_CONFIG_PATH, load_config
from common.constants import TAG_LEN, Endpoint
from common.framing import DeadlineSocket, FramingError, recv_frame, send_frame
from common.handshake import HandshakeError
from common.keys import KeyLoadError, load_private_key, validate_uid

DEFENDED, SUCCEEDED, INVALID = 0, 1, 2
"""Exit statuses: the defense held, the attack succeeded, or it could not be run."""

DEFAULT_USER = "alice"
SOCKET_TIMEOUT_S = 10.0
POLL_S = 0.1
BUFFER_LEN = 65536
MAX_REPLY_LEN = 1024


class AttackError(Exception):
    """Raised when an attack cannot be run or its result cannot be judged."""


def parse_target(target: str) -> Endpoint:
    """Split "host:port" into (host, port); raise AttackError if it is malformed."""
    match = re.fullmatch(r"([^:\s]+):([0-9]{1,5})", target)
    if match is None or not 1 <= int(match[2]) <= 65535:
        raise AttackError(f"invalid target {target!r}: expected host:port")
    return match[1], int(match[2])


def _check_reachable(address: Endpoint) -> None:
    try:
        socket.create_connection(address, SOCKET_TIMEOUT_S).close()
    except OSError as error:
        raise AttackError(f"cannot reach {address[0]}:{address[1]}: {error}") from error


def _check_user(user: str) -> None:
    try:
        validate_uid(user)
    except KeyLoadError as error:
        raise AttackError(str(error)) from error


def _config_for(config: dict[str, Any], address: Endpoint) -> dict[str, Any]:
    return {**config, "server": {"host": address[0], "port": address[1]}}


def _frames(data: bytes) -> list[bytes]:
    """Return the complete frames at the start of ``data``."""
    reader = types.SimpleNamespace(recv=io.BytesIO(data).read)
    frames = []
    while True:
        try:
            frames.append(recv_frame(reader, len(data)))
        except FramingError:
            return frames


def _report(defended: bool, detail: str) -> int:
    print(f"{'REJECTED' if defended else 'ATTACK SUCCEEDED'}: {detail}")
    return DEFENDED if defended else SUCCEEDED


class RecordingProxy:
    """A local TCP proxy that records what the client of its first connection sends.

    Used as a context manager. It listens on an ephemeral port of 127.0.0.1 and
    forwards each connection to ``target`` on its own thread. Leaving the context
    closes every socket and stops the threads.
    """

    def __init__(self, target: Endpoint, timeout: float = SOCKET_TIMEOUT_S) -> None:
        self.target = target
        self.timeout = timeout
        self._recorded = bytearray()
        self._lock = threading.Lock()  # guards _recorded and _sockets
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._first_closed = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(POLL_S)
        self.address: Endpoint = self._listener.getsockname()
        self._acceptor = threading.Thread(target=self._accept, daemon=True)

    def __enter__(self) -> "RecordingProxy":
        self._acceptor.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def recorded(self) -> bytes:
        """Return the bytes sent so far by the client of the first connection."""
        with self._lock:
            return bytes(self._recorded)

    def wait_first_closed(self, timeout: float) -> bool:
        """Wait for both ends of the first connection to finish sending.

        Returns False if that has not happened within ``timeout`` seconds, or if
        the connection failed instead.
        """
        return self._first_closed.wait(timeout)

    def close(self) -> None:
        """Stop listening, close every connection and wait for the threads."""
        self._stop.set()
        if self._acceptor.is_alive():
            self._acceptor.join(self.timeout)
        self._listener.close()
        with self._lock:
            sockets = list(self._sockets)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread in self._threads:
            thread.join(self.timeout)

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._forward, args=(client, not self._threads), daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def _forward(self, client: socket.socket, record: bool) -> None:
        try:
            with client, socket.create_connection(self.target, self.timeout) as server:
                client.settimeout(self.timeout)
                with self._lock:
                    self._sockets += [client, server]
                self._relay(client, server, record)
        except OSError:
            pass  # either side failing ends the connection

    def _relay(self, client: socket.socket, server: socket.socket, record: bool) -> None:
        peers = {client: server, server: client}
        with selectors.DefaultSelector() as selector:
            for sock in peers:
                selector.register(sock, selectors.EVENT_READ)
            while selector.get_map() and not self._stop.is_set():
                for key, _ in selector.select(POLL_S):
                    source = key.fileobj
                    data = source.recv(BUFFER_LEN)
                    if not data:
                        selector.unregister(source)
                        try:
                            peers[source].shutdown(socket.SHUT_WR)
                        except OSError:
                            pass  # that side is already closed
                        continue
                    if record and source is client:
                        with self._lock:
                            self._recorded += data
                    peers[source].sendall(data)
            if record and not selector.get_map():
                self._first_closed.set()


def replay_login(target: str, user: str = DEFAULT_USER, key_path: str | None = None) -> int:
    """Replay a captured login; the server must reject the stale nonce.

    Logs ``user`` in once through a recording proxy, using the user's own key at
    ``key_path`` (default <keys_dir>/<user>.pem), then sends the captured messages
    on a new connection. Returns DEFENDED or SUCCEEDED; raises AttackError if
    the result cannot be determined.
    """
    address = parse_target(target)
    _check_user(user)
    config = load_config()
    if key_path is None:
        key_path = DEFAULT_CONFIG_PATH.parent / config["keys_dir"] / f"{user}.pem"
    try:
        private_key = load_private_key(key_path)
    except KeyLoadError as error:
        raise AttackError(str(error)) from error
    _check_reachable(address)
    timeout = config["timeouts"]["login_nonce_s"]

    with RecordingProxy(address, timeout) as proxy:
        connection = ServerConnection(_config_for(config, proxy.address), user, private_key)
        try:
            connection.login()
        except HandshakeError as error:
            raise AttackError(
                f"the legitimate login failed (is {user} already online?): {error}"
            ) from error
        finally:
            connection.close()
        # The server closes its end only after marking the user offline.
        if not proxy.wait_first_closed(timeout):
            raise AttackError("the server did not close the legitimate login")
        captured = proxy.recorded()

    try:
        hello, proof = _frames(captured)
        with socket.create_connection(address, timeout) as sock:
            reader = DeadlineSocket(sock, time.monotonic() + timeout)
            send_frame(sock, hello)
            recv_frame(reader, MAX_REPLY_LEN)  # the server's new challenge
            try:
                sock.settimeout(timeout)
                send_frame(sock, proof)
                recv_frame(reader, TAG_LEN)
            except (FramingError, ConnectionError):
                return _report(True, "the server refused the replayed signature")
    except (FramingError, OSError, ValueError) as error:
        raise AttackError(f"the replay did not complete: {error}") from error
    return _report(False, f"the replayed messages logged in as {user}")


def wrong_key(target: str, user: str = DEFAULT_USER) -> int:
    """Log in as a user while signing with another key; it must be rejected.

    The key is generated for this attempt. Returns DEFENDED or SUCCEEDED; raises
    AttackError if the result cannot be determined, for example because the
    server closed the connection before a signature was sent.
    """
    address = parse_target(target)
    _check_user(user)
    config = load_config()
    _check_reachable(address)
    timeout = config["timeouts"]["login_nonce_s"]
    throwaway = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with RecordingProxy(address, timeout) as proxy:
        connection = ServerConnection(_config_for(config, proxy.address), user, throwaway)
        try:
            connection.login()
        except HandshakeError as error:
            closed = isinstance(error.__cause__, (FramingError, ConnectionError))
            if not closed:
                raise AttackError(f"the login did not complete: {error}") from error
            if len(_frames(proxy.recorded())) < 2:
                raise AttackError(
                    f"the server closed before the signature was sent (is {user} registered?)"
                ) from error
            return _report(True, "the server refused a signature made with the wrong key")
        finally:
            connection.close()
    return _report(False, f"logged in as {user} with the wrong key")


def _peer_demo(func: Any, success: str, failure: str) -> int:
    try:
        defended = func()
    except peer_attacks.DemoError as error:
        raise AttackError(str(error)) from error
    return _report(defended, success if defended else failure)


def tamper(target: str | None = None) -> int:
    """Modify a chat record in transit; the receiver must reject its tag."""
    return _peer_demo(peer_attacks.tamper, "bob refused the modified record",
                      "bob accepted a modified record")


def replay_record(target: str | None = None) -> int:
    """Resend a captured chat record; the receiver must reject its sequence number."""
    return _peer_demo(peer_attacks.replay_record, "bob refused the replayed record",
                      "bob accepted a replayed record")


def fabricate(target: str | None = None) -> int:
    """Inject a made-up chat record; the receiver must reject its tag."""
    return _peer_demo(peer_attacks.fabricate, "bob refused the forged record",
                      "bob accepted a forged record")


def sniff(target: str | None = None) -> int:
    """Capture a chat on the wire; no message text may appear in it."""
    return _peer_demo(peer_attacks.sniff, "the capture held no plaintext",
                      "plaintext was visible on the wire")


def flood(target: str) -> int:
    """Open many connections to raise the risk score and trigger migration."""
    address = parse_target(target)
    _check_reachable(address)
    moved = peer_attacks.flood(address)
    return _report(moved, "the client moved its chat to a new endpoint" if moved
                   else "the endpoint stayed open under the flood")


def mtd_demo(target: str | None = None) -> int:
    """Show scheduled migration, risk-triggered migration and reduced tracking."""
    return _peer_demo(peer_attacks.mtd_demo, "all three MTD checks held",
                      "an MTD check failed (see above)")


COMMANDS = {
    "replay-login": replay_login,
    "wrong-key": wrong_key,
    "tamper": tamper,
    "replay-record": replay_record,
    "fabricate": fabricate,
    "sniff": sniff,
    "flood": flood,
    "mtd-demo": mtd_demo,
}
LOCAL_DEMOS = (tamper, replay_record, fabricate, sniff, mtd_demo)
"""Attacks that run their own alice-bob session and need no --target."""


def build_parser() -> argparse.ArgumentParser:
    """Return the parser with one subcommand per attack."""
    parser = argparse.ArgumentParser(prog="attacker.attack", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, func in COMMANDS.items():
        sub = subparsers.add_parser(name, help=func.__doc__.splitlines()[0])
        if func not in LOCAL_DEMOS:
            sub.add_argument("--target", required=True, metavar="host:port")
        if func in (replay_login, wrong_key):
            sub.add_argument("--user", default=DEFAULT_USER, help="user to impersonate")
        if func is replay_login:
            sub.add_argument(
                "--key",
                dest="key_path",
                metavar="path",
                help="the user's own private key (default: keys/<user>.pem)",
            )
        sub.set_defaults(func=func)
    return parser


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, run the chosen attack and exit with its status."""
    options = vars(build_parser().parse_args(argv))
    func = options.pop("func")
    del options["command"]
    try:
        status = func(**options)
    except AttackError as error:
        print(f"error: {error}", file=sys.stderr)
        status = INVALID
    sys.exit(status)


if __name__ == "__main__":
    main()
