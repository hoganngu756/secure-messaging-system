"""Command-line client. Run with ``python -m client.cli --user U --key PATH``."""

import argparse
import queue
import re
import socket
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from client.mtd.pool import EndpointPool
from client.peer_session import PeerSession
from client.server_conn import (
    ChatApproval,
    Disconnected,
    Incoming,
    ServerConnection,
    ServerConnectionError,
    Withdrawn,
)
from common.config import load_config
from common.constants import MAX_PAYLOAD_LEN, Endpoint, MsgType
from common.handshake import HandshakeError
from common.keys import KeyLoadError, load_private_key, validate_uid

COMMANDS = ("list", "chat", "accept", "decline", "send", "close", "quit")
"""Interactive commands:

list              show idle users
chat <user>       request a chat
accept <user>     accept an incoming request
decline <user>    decline an incoming request
send <text>       send a message to the peer
close             end the current session
quit              log out and exit
"""

_ARGUMENTS = {"chat": "<user>", "accept": "<user>", "decline": "<user>", "send": "<text>"}

MAX_LISTEN_ATTEMPTS = 20
INPUT_POLL_S = 0.2
STOP_WAIT_S = 2.0


def open_endpoint_listener(config: dict[str, Any]) -> tuple[socket.socket, Endpoint]:
    """Return (listener, endpoint) for an endpoint picked from mtd.endpoint_pool.

    Picks again if the endpoint cannot be bound, and raises OSError after
    MAX_LISTEN_ATTEMPTS failures.
    """
    entries = config["mtd"]["endpoint_pool"]
    pool = EndpointPool([(entry["host"], entry["port"]) for entry in entries])
    for _ in range(MAX_LISTEN_ATTEMPTS):
        endpoint = pool.pick()
        try:
            return socket.create_server(endpoint), endpoint
        except OSError as error:
            last_error = error
    raise OSError(f"no endpoint in the pool could be used: {last_error}")


def _printable(text: str) -> str:
    """Replace control characters, which could otherwise drive the terminal."""
    return "".join(char if char.isprintable() or char == "\t" else "�" for char in text)


def _describe(error: Exception) -> str:
    return _printable(str(error)) or type(error).__name__


@dataclass(eq=False)
class _Chat:
    """The one chat being set up or in progress."""

    peer: str
    sid: bytes | None = None
    session: PeerSession | None = None
    listener: socket.socket | None = None
    established: bool = False
    ended: bool = False


class Client:
    """An interactive client handling one command line at a time.

    At most one chat is being set up or in progress. Setting it up and receiving
    from the peer happen on background threads, so commands are still accepted.
    """

    def __init__(
        self,
        config: dict[str, Any],
        uid: str,
        private_key: RSAPrivateKey,
        *,
        session_factory: Callable[..., PeerSession] = PeerSession,
        open_listener: Callable[
            [dict[str, Any]], tuple[socket.socket, Endpoint]
        ] = open_endpoint_listener,
        out: Callable[[str], None] = print,
    ) -> None:
        self.config = config
        self.uid = uid
        self.private_key = private_key
        self.connection = ServerConnection(config, uid, private_key)
        self.connection_lost = False
        self._session_factory = session_factory
        self._open_listener = open_listener
        self._out = out
        self._out_lock = threading.Lock()
        self._lock = threading.Lock()  # guards _chat, its fields, _pending and _stopping
        self._chat: _Chat | None = None
        self._pending: set[str] = set()
        self._stopping = False
        self._stopped = threading.Event()

    @property
    def ended(self) -> bool:
        """True once the client has quit or lost the server connection."""
        return self._stopped.is_set()

    def login(self) -> None:
        """Log in and start watching for notices from the server.

        Raises HandshakeError if the login fails.
        """
        self.connection.login()
        threading.Thread(target=self._watch_events, daemon=True).start()

    def handle(self, line: str) -> bool:
        """Run one command line. Return False once the client has ended."""
        if self._stopping:
            return False
        match = re.match(r"\s*(\S+)(?:\s(.*))?", line.rstrip("\r\n"), re.DOTALL)
        if match is None:
            self._say(f"type a command: {', '.join(COMMANDS)}")
            return True
        command, rest = match[1], match[2] or ""
        argument = rest if command == "send" else rest.strip()

        if command not in COMMANDS:
            self._say(f"unknown command; commands are: {', '.join(COMMANDS)}")
        elif command in _ARGUMENTS and not argument.strip():
            self._say(f"usage: {command} {_ARGUMENTS[command]}")
        elif command not in _ARGUMENTS and argument:
            self._say(f"usage: {command}")
        elif command == "quit":
            self.quit()
            return False
        else:
            try:
                self._run(command, argument)
            except ServerConnectionError:
                self._lose_connection()
                return False
        return True

    def quit(self) -> None:
        """End any chat, reporting END, and close the server connection."""
        self._stop()

    def _run(self, command: str, argument: str) -> None:
        if command == "list":
            users = self.connection.list_idle()
            self._say(f"available: {', '.join(users)}" if users else "no one is available")
        elif command == "send":
            self._send(argument)
        elif command == "close":
            chat = self._active_chat()
            if chat is None:
                self._say("not in a session")
            else:
                self._finish(chat, f"session with {chat.peer} ended")
        else:
            try:
                validate_uid(argument)
            except KeyLoadError:
                self._say("invalid user ID")
                return
            if command == "chat":
                self._request(argument)
            elif command == "accept":
                self._accept(argument)
            else:
                self._decline(argument)

    def _request(self, user: str) -> None:
        with self._lock:
            chat = None if self._chat is not None else _Chat(user)
            if chat is not None:
                self._chat = chat
        if chat is None:
            self._say("already in a session or waiting for one")
            return
        self._say(f"waiting for {user}")
        threading.Thread(target=self._initiate, args=(chat,), daemon=True).start()

    def _accept(self, user: str) -> None:
        with self._lock:
            problem = None
            if self._chat is not None:
                problem = "already in a session or waiting for one"
            elif user not in self._pending:
                problem = f"no pending request from {user}"
            else:
                self._pending.remove(user)
                chat = self._chat = _Chat(user)
        if problem is not None:
            self._say(problem)
            return
        self._say(f"accepting {user}")
        threading.Thread(target=self._respond, args=(chat,), daemon=True).start()

    def _decline(self, user: str) -> None:
        with self._lock:
            pending = user in self._pending
            self._pending.discard(user)
        if not pending:
            self._say(f"no pending request from {user}")
            return
        self.connection.decline(user)
        self._say(f"declined {user}")

    def _send(self, text: str) -> None:
        chat = self._active_chat()
        if chat is None:
            self._say("not in a session")
            return
        data = text.encode(errors="replace")
        if len(data) > MAX_PAYLOAD_LEN:
            self._say("message is too long")
            return
        try:
            chat.session.send(data)
        except Exception as error:
            self._finish(chat, f"session with {chat.peer} ended: {_describe(error)}")

    def _initiate(self, chat: _Chat) -> None:
        try:
            approval = self.connection.request_chat(chat.peer)
            if approval is None:
                self._finish(
                    chat, f"request to {chat.peer} was declined, refused or expired"
                )
                return
            self._establish(
                chat, approval, lambda session: session.connect_as_initiator(approval.endpoint)
            )
        except ServerConnectionError:
            self._lose_connection()
        except Exception as error:
            self._finish(chat, f"could not connect to {chat.peer}: {_describe(error)}")

    def _respond(self, chat: _Chat) -> None:
        try:
            listener, endpoint = self._open_listener(self.config)
        except Exception as error:
            with self._lock:
                self._pending.add(chat.peer)  # the request can still be answered
            self._finish(chat, f"could not listen for {chat.peer}: {_describe(error)}")
            return
        with self._lock:
            abandoned = chat.ended
            if not abandoned:
                chat.listener = listener
        if abandoned:
            listener.close()
            return
        try:
            approval = self.connection.accept(chat.peer, endpoint)
            if approval is None:
                self._finish(chat, f"the request from {chat.peer} expired")
                return
            self._establish(
                chat, approval, lambda session: session.accept_as_responder(listener)
            )
        except ServerConnectionError:
            self._lose_connection()
        except Exception as error:
            self._finish(chat, f"could not connect to {chat.peer}: {_describe(error)}")

    def _establish(
        self,
        chat: _Chat,
        approval: ChatApproval,
        run_handshake: Callable[[PeerSession], None],
    ) -> None:
        """Create the session for an approved chat, run its handshake and start receiving.

        Does nothing more if the chat is ended while this runs; whoever ended it
        reports END, unless it was ended before the SID was recorded.
        """
        with self._lock:
            abandoned = chat.ended
            if not abandoned:
                chat.sid = approval.sid
        if abandoned:
            self._report_end(approval.sid)
            return
        session = self._session_factory(
            self.config, self.uid, approval.peer_id, approval.sid, self.private_key
        )
        if hasattr(session, "notify"):
            session.notify = self._say  # migration and risk status lines
        with self._lock:
            abandoned = chat.ended
            if not abandoned:
                chat.session = session
        if abandoned:
            self._close_quietly(session)
            return
        run_handshake(session)
        with self._lock:
            if chat.ended:
                return
            chat.established = True
            listener, chat.listener = chat.listener, None
        if listener is not None:
            listener.close()
        self._say(f"connected to {chat.peer}")
        threading.Thread(target=self._receive, args=(chat,), daemon=True).start()

    def _receive(self, chat: _Chat) -> None:
        reason = ""
        try:
            while True:
                msg_type, payload = chat.session.recv()
                if msg_type is MsgType.CLOSE:
                    break
                if msg_type is MsgType.DATA:
                    text = _printable(payload.decode(errors="replace"))
                    self._say(f"{chat.peer}: {text}")
        except Exception as error:
            reason = f": {_describe(error)}"
        self._finish(chat, f"session with {chat.peer} ended{reason}")

    def _watch_events(self) -> None:
        while True:
            try:
                event = self.connection.next_event()
            except ServerConnectionError:
                return
            if isinstance(event, Incoming):
                user = event.requester
                with self._lock:
                    self._pending.add(user)
                self._say(f"{user} wants to chat (accept {user} or decline {user})")
            elif isinstance(event, Withdrawn):
                with self._lock:
                    pending = event.other in self._pending
                    self._pending.discard(event.other)
                if pending:
                    self._say(f"the request from {event.other} is no longer pending")
            elif isinstance(event, Disconnected):
                self._lose_connection()
                return

    def _active_chat(self) -> _Chat | None:
        with self._lock:
            chat = self._chat
            return chat if chat is not None and chat.established and not chat.ended else None

    def _finish(self, chat: _Chat, message: str | None = None) -> None:
        """End a chat once: close it, report END if it has a SID and become idle."""
        with self._lock:
            if chat.ended:
                return
            chat.ended = True
            sid, session, listener = chat.sid, chat.session, chat.listener
        if session is not None:
            self._close_quietly(session)
        if listener is not None:
            listener.close()
        if sid is not None:
            self._report_end(sid)
        with self._lock:
            if self._chat is chat:
                self._chat = None
        if message is not None:
            self._say(message)

    def _report_end(self, sid: bytes) -> None:
        try:
            self.connection.report_end(sid)
        except ServerConnectionError:
            pass  # the server ends the sessions of a disconnected user

    def _close_quietly(self, session: PeerSession) -> None:
        try:
            session.close()
        except Exception as error:
            self._say(f"error while closing the session: {_describe(error)}")

    def _lose_connection(self) -> None:
        self._stop(lost=True)

    def _stop(self, lost: bool = False) -> None:
        with self._lock:
            first = not self._stopping
            self._stopping = True
            chat = self._chat
        if not first:
            self._stopped.wait(STOP_WAIT_S)
            return
        if lost:
            self.connection_lost = True
            self._say("lost the connection to the server")
        try:
            if chat is not None:
                self._finish(chat)
            self.connection.close()
        finally:
            self._stopped.set()

    def _say(self, message: str) -> None:
        with self._out_lock:
            self._out(message)


def build_parser() -> argparse.ArgumentParser:
    """Return the parser for the client's command-line arguments."""
    parser = argparse.ArgumentParser(prog="client.cli", description="Secure chat client")
    parser.add_argument("--user", required=True, help="user ID")
    parser.add_argument("--key", required=True, help="path to the user's RSA private key (PEM)")
    return parser


def _input_lines() -> "queue.Queue[str | None]":
    """Read standard input on a daemon thread; None marks the end of input."""
    try:
        # A separate stream, so exiting does not wait on a read of sys.stdin.
        stream = open(
            sys.stdin.fileno(), encoding=sys.stdin.encoding, errors="replace", closefd=False
        )
    except (AttributeError, OSError, ValueError):
        stream = sys.stdin
    lines: queue.Queue[str | None] = queue.Queue()

    def read() -> None:
        try:
            for line in iter(stream.readline, ""):
                lines.put(line)
        finally:
            lines.put(None)

    threading.Thread(target=read, daemon=True).start()
    return lines


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, log in and run the interactive command loop.

    quit, end of input and Ctrl-C all log out. Exits with a nonzero status if
    the key cannot be loaded, the login fails or the server connection is lost.
    """
    args = build_parser().parse_args(argv)
    try:
        config = load_config()
        private_key = load_private_key(args.key)
    except (KeyLoadError, OSError, ValueError) as error:
        sys.exit(f"error: {error}")
    client = Client(config, args.user, private_key)
    try:
        client.login()
        print(f"logged in as {args.user}; commands: {', '.join(COMMANDS)}")
        lines = _input_lines()
        while not client.ended:
            try:
                line = lines.get(timeout=INPUT_POLL_S)
            except queue.Empty:
                continue
            if line is None or not client.handle(line):
                break
    except HandshakeError as error:
        sys.exit(f"error: {error}")
    except KeyboardInterrupt:
        pass
    finally:
        client.quit()
    if client.connection_lost:
        sys.exit(1)


if __name__ == "__main__":
    main()
