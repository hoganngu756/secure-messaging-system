import io
import os
import queue
import socket
import sys
import threading

import pytest
from cryptography.hazmat.primitives import serialization

import client.cli as cli
from client.cli import MAX_LISTEN_ATTEMPTS, Client, open_endpoint_listener
from common.constants import MAX_PAYLOAD_LEN, MsgType, ServerState
from common.handshake import HandshakeError

pytestmark = pytest.mark.usefixtures("missing_helpers")

ENDPOINT = ("127.0.0.1", 9003)
IDLE, BUSY, OFFLINE = ServerState.IDLE, ServerState.BUSY, ServerState.OFFLINE


class Output:
    """Collects printed messages and waits for one to appear."""

    def __init__(self):
        self.lines = []
        self.changed = threading.Condition()

    def __call__(self, message):
        with self.changed:
            self.lines.append(message)
            self.changed.notify_all()

    def count(self, text):
        return sum(text in line for line in self.lines)

    def wait_for(self, text, count=1):
        def found():
            return self.count(text) >= count

        with self.changed:
            assert self.changed.wait_for(found, timeout=10), f"no {text!r} in {self.lines}"

    def text(self):
        return "\n".join(self.lines)


class FakeSession:
    def __init__(self, arguments, behaviour):
        self.arguments = arguments
        self.behaviour = behaviour
        self.endpoint = self.listener = None
        self.sent = []
        self.closed = 0
        self.incoming = queue.Queue()

    def _handshake(self):
        if self.behaviour.release is not None:
            self.behaviour.entered.set()
            self.behaviour.release.wait(timeout=10)
        if self.behaviour.handshake_error is not None:
            raise self.behaviour.handshake_error

    def connect_as_initiator(self, endpoint):
        self.endpoint = endpoint
        self._handshake()

    def accept_as_responder(self, listener):
        self.listener = listener
        self._handshake()

    def send(self, data):
        if self.behaviour.send_error is not None:
            raise self.behaviour.send_error
        self.sent.append(data)

    def recv(self):
        item = self.incoming.get(timeout=30)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self.closed += 1
        self.incoming.put(OSError("closed"))


class FakeListener:
    closed = False

    def close(self):
        self.closed = True


class User:
    """A logged-in Client with fake peer sessions and listeners."""

    def __init__(self, config, uid, key):
        self.out = Output()
        self.sessions = []
        self.listeners = []
        self.ends = []
        self.handshake_error = self.send_error = self.listen_error = None
        self.release = None
        self.entered = threading.Event()
        self.client = Client(
            config,
            uid,
            key,
            session_factory=self._session,
            open_listener=self._listen,
            out=self.out,
        )
        self.client.login()
        report_end = self.client.connection.report_end

        def counted(sid):
            self.ends.append(sid)
            report_end(sid)

        self.client.connection.report_end = counted
        self.client.connection.list_idle()  # answered only once the server can reach us

    def _session(self, *arguments):
        self.sessions.append(FakeSession(arguments, self))
        return self.sessions[-1]

    def _listen(self, config):
        if self.listen_error is not None:
            raise self.listen_error
        self.listeners.append(FakeListener())
        return self.listeners[-1], ENDPOINT

    def do(self, line):
        assert self.client.handle(line) is True


@pytest.fixture
def user(server_config, private_keys):
    """Return a function creating a logged-in user."""
    users = []

    def create(uid):
        users.append(User(server_config, uid, private_keys[uid]))
        return users[-1]

    yield create
    for created in users:
        if created.release is not None:
            created.release.set()
        created.client.quit()


@pytest.fixture
def states(table):
    return lambda *uids: [table.state_of(uid) for uid in uids]


def connect(alice, bob):
    """Have ``alice`` start a chat with ``bob`` and wait until both are connected."""
    asked = f"{alice.client.uid} wants to chat"
    expected = [
        (bob, asked),
        (alice, f"connected to {bob.client.uid}"),
        (bob, f"connected to {alice.client.uid}"),
    ]
    counts = [each.out.count(text) + 1 for each, text in expected]
    alice.do(f"chat {bob.client.uid}")
    bob.out.wait_for(asked, counts[0])
    bob.do(f"accept {alice.client.uid}")
    for (each, text), count in zip(expected[1:], counts[1:]):
        each.out.wait_for(text, count)


# Listing and chat setup


def test_list(server, user):
    alice = user("alice")
    alice.do("list")
    assert alice.out.lines[-1] == "no one is available"
    user("carol")
    user("bob")
    alice.do("list")
    assert alice.out.lines[-1] == "available: bob, carol"


def test_full_flow(server, user, states, private_keys):
    alice, bob = user("alice"), user("bob")
    alice.do("chat bob")
    assert "waiting for bob" in alice.out.lines
    bob.out.wait_for("alice wants to chat (accept alice or decline alice)")
    bob.do("accept alice")
    alice.out.wait_for("connected to bob")
    bob.out.wait_for("connected to alice")
    (initiator,), (responder,) = alice.sessions, bob.sessions
    _, my_id, peer_id, sid, key = initiator.arguments
    assert (my_id, peer_id, key) == ("alice", "bob", private_keys["alice"])
    assert responder.arguments[1:4] == ("bob", "alice", sid)
    assert initiator.endpoint == ENDPOINT
    assert responder.listener is bob.listeners[0] and bob.listeners[0].closed
    assert states("alice", "bob") == [BUSY, BUSY]

    alice.do("send hello   there  ")
    alice.do("send  indented")
    assert initiator.sent == [b"hello   there  ", b" indented"]
    responder.incoming.put((MsgType.DATA, b"hi bob"))
    bob.out.wait_for("alice: hi bob")


@pytest.mark.parametrize("ending", ["local close", "peer CLOSE", "receive error"])
def test_ending_a_session_reports_end_once_each(server, user, states, wait_until, ending):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    if ending == "local close":
        alice.do("close")
        bob.sessions[0].incoming.put((MsgType.CLOSE, b""))
    elif ending == "peer CLOSE":
        for each in (alice, bob):
            each.sessions[0].incoming.put((MsgType.CLOSE, b""))
    else:
        for each in (alice, bob):
            each.sessions[0].incoming.put(ValueError("bad record"))
    alice.out.wait_for("session with bob ended")
    bob.out.wait_for("session with alice ended")
    wait_until(lambda: states("alice", "bob") == [IDLE, IDLE])
    sid = alice.sessions[0].arguments[3]
    assert alice.ends == [sid] and bob.ends == [sid]
    assert alice.sessions[0].closed == 1 and bob.sessions[0].closed == 1
    alice.do("close")
    assert alice.out.lines[-1] == "not in a session"
    connect(bob, alice)  # both can chat again


def test_peer_text_cannot_control_the_terminal(server, user):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    alice.sessions[0].incoming.put((MsgType.DATA, b"a\x1b[2J\r\nb\xff\tc"))
    alice.out.wait_for("bob: a�[2J��b�\tc")


def test_other_record_types_are_ignored(server, user):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    alice.sessions[0].incoming.put((MsgType.MIG_ACK, b"x"))
    alice.sessions[0].incoming.put((MsgType.DATA, b"after"))
    alice.out.wait_for("bob: after")
    assert alice.ends == []


def test_decline(server, user, states):
    alice, bob = user("alice"), user("bob")
    alice.do("chat bob")
    bob.out.wait_for("alice wants to chat")
    bob.do("decline alice")
    alice.out.wait_for("request to bob was declined, refused or expired")
    assert states("alice", "bob") == [IDLE, IDLE]
    assert alice.sessions == [] and alice.ends == [] and bob.ends == []
    bob.do("accept alice")
    assert bob.out.lines[-1] == "no pending request from alice"
    connect(alice, bob)


@pytest.mark.parametrize("target", ["alice", "dave"])
def test_refused_request(server, user, states, target):
    alice = user("alice")
    alice.do(f"chat {target}")
    alice.out.wait_for(f"request to {target} was declined, refused or expired")
    assert states("alice") == [IDLE]


def test_expiry(start, user, server_config, table, states):
    server_config["timeouts"]["chat_request_s"] = table.chat_request_timeout_s = 0.3
    start()
    alice, bob = user("alice"), user("bob")
    alice.do("chat bob")
    bob.out.wait_for("the request from alice is no longer pending")
    alice.out.wait_for("request to bob was declined, refused or expired")
    bob.do("accept alice")
    assert bob.out.lines[-1] == "no pending request from alice"
    with bob.client._lock:  # as if accept were typed before the notice arrived
        bob.client._pending.add("alice")
    bob.do("accept alice")
    bob.out.wait_for("the request from alice expired")
    assert bob.listeners[0].closed
    assert bob.sessions == [] and bob.ends == []
    assert states("alice", "bob") == [IDLE, IDLE]


def test_listen_failure_keeps_the_request(server, user):
    alice, bob = user("alice"), user("bob")
    alice.do("chat bob")
    bob.out.wait_for("alice wants to chat")
    bob.listen_error = OSError("all ports busy")
    bob.do("accept alice")
    bob.out.wait_for("could not listen for alice: all ports busy")
    bob.listen_error = None
    bob.do("accept alice")
    alice.out.wait_for("connected to bob")


# Invalid and wrong-state commands


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   \n",
        "dance",
        "LIST",
        "list now",
        "close now",
        "quit now",
        "chat",
        "chat   ",
        "accept",
        "decline",
        "send",
        "send    ",
        "chat ../x",
        "chat bob carol",
        f"accept {'x' * 33}",
        "decline é",
        "send hello",
        "close",
        "accept bob",
        "decline bob",
    ],
)
def test_invalid_commands_change_nothing(server, user, states, line):
    alice, _ = user("alice"), user("bob")
    printed = len(alice.out.lines)
    sent = alice.client.connection.channel.send_seq
    alice.do(line)
    assert len(alice.out.lines) == printed + 1
    assert alice.client.connection.channel.send_seq == sent
    assert alice.client._chat is None
    assert states("alice", "bob") == [IDLE, IDLE]


@pytest.mark.parametrize("line", ["chat carol", "accept carol"])
def test_chat_and_accept_refused_while_busy(server, user, states, line):
    alice, bob, _ = user("alice"), user("bob"), user("carol")
    alice.do("chat bob")
    alice.do(line)
    assert alice.out.lines[-1] == "already in a session or waiting for one"
    alice.do("send too early")
    assert alice.out.lines[-1] == "not in a session"
    bob.out.wait_for("alice wants to chat")
    bob.do("accept alice")
    alice.out.wait_for("connected to bob")
    alice.do(line)
    assert alice.out.lines[-1] == "already in a session or waiting for one"
    assert len(alice.sessions) == 1 and states("carol") == [IDLE]


# Session failures


@pytest.mark.parametrize("failing", ["initiator", "responder"])
def test_failed_handshake_reports_end(server, user, states, wait_until, failing):
    alice, bob = user("alice"), user("bob")
    broken, other = (alice, bob) if failing == "initiator" else (bob, alice)
    broken.handshake_error = HandshakeError("bad signature")
    alice.do("chat bob")
    bob.out.wait_for("alice wants to chat")
    bob.do("accept alice")
    broken.out.wait_for(f"could not connect to {other.client.uid}: bad signature")
    assert broken.ends == [broken.sessions[0].arguments[3]]
    assert broken.sessions[0].closed == 1
    wait_until(lambda: bob.listeners and all(listener.closed for listener in bob.listeners))
    wait_until(lambda: states("alice", "bob") == [IDLE, IDLE])
    broken.do("close")
    assert broken.out.lines[-1] == "not in a session"


def test_failed_real_handshake_is_handled(server, user, private_keys, server_config):
    # bob's listener is a fake, so alice's real PeerSession cannot connect.
    bob = user("bob")
    out = Output()
    alice = Client(server_config, "alice", private_keys["alice"], out=out)
    try:
        alice.login()
        alice.connection.list_idle()
        assert alice.handle("chat bob")
        bob.out.wait_for("alice wants to chat")
        bob.do("accept alice")
        out.wait_for("could not connect to bob: handshake failed")
        assert alice.handle("list")
    finally:
        alice.quit()


def test_send_failure_ends_the_session(server, user, states, wait_until):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    alice.send_error = BrokenPipeError("peer gone")
    alice.do("send hello")
    alice.out.wait_for("session with bob ended: peer gone")
    assert len(alice.ends) == 1
    wait_until(lambda: states("alice") == [IDLE])


def test_oversized_message_keeps_the_session(server, user):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    alice.do("send " + "x" * (MAX_PAYLOAD_LEN + 1))
    assert alice.out.lines[-1] == "message is too long"
    alice.do("send ok")
    assert alice.sessions[0].sent == [b"ok"]


# Quitting and disconnecting


def test_quit_in_a_session(server, user, states, wait_until):
    alice, bob = user("alice"), user("bob")
    connect(alice, bob)
    assert alice.client.handle("quit") is False
    assert alice.client.ended and not alice.client.connection_lost
    assert alice.ends == [alice.sessions[0].arguments[3]]
    assert alice.sessions[0].closed == 1
    assert alice.client.connection.sock.fileno() == -1
    assert alice.client.handle("list") is False
    alice.client.quit()
    assert len(alice.ends) == 1
    wait_until(lambda: states("alice", "bob") == [OFFLINE, IDLE])
    assert "lost" not in alice.out.text()


def test_quit_while_waiting(server, user, states, wait_until):
    alice, bob = user("alice"), user("bob")
    alice.do("chat bob")
    bob.out.wait_for("alice wants to chat")
    assert alice.client.handle("quit") is False
    bob.out.wait_for("the request from alice is no longer pending")
    wait_until(lambda: states("alice", "bob") == [OFFLINE, IDLE])
    assert alice.ends == [] and "lost" not in alice.out.text()


def test_quit_during_a_handshake(server, user, states, wait_until):
    alice, bob = user("alice"), user("bob")
    alice.release = threading.Event()
    alice.do("chat bob")
    bob.out.wait_for("alice wants to chat")
    bob.do("accept alice")
    assert alice.entered.wait(timeout=10)
    assert alice.client.handle("quit") is False
    alice.release.set()
    assert len(alice.ends) == 1 and alice.sessions[0].closed == 1
    wait_until(lambda: states("alice") == [OFFLINE])
    assert "connected" not in alice.out.text()


@pytest.mark.parametrize("stage", ["idle", "waiting", "session"])
def test_server_connection_lost(server, user, wait_until, stage):
    alice, bob = user("alice"), user("bob")
    if stage == "waiting":
        alice.do("chat bob")
        bob.out.wait_for("alice wants to chat")
    elif stage == "session":
        connect(alice, bob)
    server.shut_down()
    for each in (alice, bob):
        each.out.wait_for("lost the connection to the server")
        wait_until(lambda: each.client.ended)
        assert each.client.connection_lost
        assert each.client.handle("list") is False
        assert sum("lost the connection" in line for line in each.out.lines) == 1
        assert all(session.closed == 1 for session in each.sessions)


# Listening


class FakePool:
    picks: list = []

    def __init__(self, endpoints):
        self.endpoints = endpoints

    def pick(self, exclude=None):
        return FakePool.picks.pop(0)


def test_listener_retries_after_a_bind_failure(config, monkeypatch):
    monkeypatch.setattr(cli, "EndpointPool", FakePool)
    with socket.create_server(("127.0.0.1", 0)) as busy:
        taken = busy.getsockname()
        FakePool.picks = [taken, taken, ("127.0.0.1", 0)]
        listener, endpoint = open_endpoint_listener(config)
        with listener:
            assert endpoint == ("127.0.0.1", 0)
            with socket.create_connection(listener.getsockname(), timeout=5):
                pass
    assert FakePool.picks == []


def test_listener_gives_up(config, monkeypatch):
    monkeypatch.setattr(cli, "EndpointPool", FakePool)
    with socket.create_server(("127.0.0.1", 0)) as busy:
        FakePool.picks = [busy.getsockname()] * (MAX_LISTEN_ATTEMPTS + 5)
        with pytest.raises(OSError, match="no endpoint"):
            open_endpoint_listener(config)
    assert len(FakePool.picks) == 5


def test_listener_uses_the_configured_pool(config, monkeypatch):
    seen = []

    class RecordingPool(FakePool):
        def __init__(self, endpoints):
            seen.extend(endpoints)

        def pick(self, exclude=None):
            return ("127.0.0.1", 0)

    monkeypatch.setattr(cli, "EndpointPool", RecordingPool)
    open_endpoint_listener(config)[0].close()
    assert seen == [("127.0.0.1", port) for port in range(9001, 9007)]


# main()


def write_key(path, key):
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)


@pytest.fixture
def run_main(server_config, monkeypatch, tmp_path, private_keys):
    """Return a function running main() as alice against the test configuration."""
    monkeypatch.setattr(cli, "load_config", lambda: server_config)

    def run(stdin="", key="alice"):
        if stdin is not None:
            monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        path = write_key(tmp_path / f"{key}.pem", private_keys[key])
        cli.main(["--user", "alice", "--key", path])

    return run


def assert_clean_failure(caught, capsys, text):
    assert isinstance(caught.value.code, str) and text in caught.value.code
    assert "Traceback" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("content", [None, b"", b"not a key"])
def test_main_with_an_unusable_key(tmp_path, capsys, content):
    path = tmp_path / "key.pem"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(SystemExit) as caught:
        cli.main(["--user", "alice", "--key", str(path)])
    assert_clean_failure(caught, capsys, "cannot load private key")


def test_main_with_a_rejected_login(server, run_main, capsys):
    with pytest.raises(SystemExit) as caught:
        run_main(key="mallory")
    assert_clean_failure(caught, capsys, "login failed")


def test_main_without_a_server(run_main, server_config, capsys):
    with socket.create_server(("127.0.0.1", 0)) as unused:
        server_config["server"] = {"host": "127.0.0.1", "port": unused.getsockname()[1]}
    with pytest.raises(SystemExit) as caught:
        run_main()
    assert_clean_failure(caught, capsys, "login failed")


@pytest.mark.parametrize("stdin", ["", "list\n", "list\nquit\nlist\n", "nonsense"])
def test_main_logs_out_on_quit_or_end_of_input(
    server, run_main, table, capsys, wait_until, stdin
):
    run_main(stdin)
    wait_until(lambda: table.state_of("alice") is OFFLINE)
    output = capsys.readouterr().out
    assert "logged in as alice" in output
    assert output.count("no one is available") <= 1


def test_main_logs_out_on_keyboard_interrupt(
    server, run_main, table, monkeypatch, wait_until
):
    def interrupt(self, line):
        raise KeyboardInterrupt

    monkeypatch.setattr(Client, "handle", interrupt)
    run_main("list\n")
    wait_until(lambda: table.state_of("alice") is OFFLINE)


def test_main_exits_when_the_server_is_lost(
    server, run_main, table, monkeypatch, capsys, wait_until
):
    read_end, write_end = os.pipe()
    with open(read_end) as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        outcome = []

        def run():
            try:
                run_main(stdin=None)
            except SystemExit as error:
                outcome.append(error.code)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            wait_until(lambda: table.state_of("alice") is ServerState.IDLE)
            server.shut_down()
            thread.join(timeout=10)  # while input is still open
            assert outcome == [1]
        finally:
            os.close(write_end)
    assert "lost the connection" in capsys.readouterr().out
