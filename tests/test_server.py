import logging
import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization

import server.server as server_module
from client.server_conn import ServerConnection
from common.constants import HEADER_LEN, SID_LEN, MsgType, ServerState
from common.encoding import pack_fields
from common.handshake import HandshakeError
from common.messages import (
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
from common.records import RecordChannel, seal
from server.server import (
    MAX_INVALID_MESSAGES,
    ChannelRegistry,
    enable_keepalive,
    run_server,
    set_send_timeout,
)
from server.state import StateTable

pytestmark = pytest.mark.usefixtures("missing_helpers")

ENDPOINT = ("127.0.0.1", 9001)
OFFLINE, IDLE, PENDING, BUSY = (
    ServerState.OFFLINE,
    ServerState.IDLE,
    ServerState.PENDING,
    ServerState.BUSY,
)


def wait_until(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.01)


class RunningServer:
    """run_server in a thread, listening on a free port."""

    def __init__(self, config, table=None, listener=None):
        sock = socket.create_server(("127.0.0.1", 0)) if listener is None else listener
        self.address = sock.getsockname()
        config["server"] = {"host": self.address[0], "port": self.address[1]}
        self.config = config
        self.table = table
        self.stop = threading.Event()
        self.thread = threading.Thread(
            target=run_server,
            args=(config,),
            kwargs={"listener": sock, "stop": self.stop, "state_table": table},
            daemon=True,
        )
        self.thread.start()

    def shut_down(self):
        self.stop.set()
        self.thread.join(timeout=10)
        assert not self.thread.is_alive(), "server did not stop"


class Client:
    """A logged-in client speaking server-channel messages."""

    def __init__(self, config, uid, key):
        self.uid = uid
        self.connection = ServerConnection(config, uid, key)
        self.connection.login()
        self.sock = self.connection.sock
        self.sock.settimeout(10)
        self.channel = self.connection.channel

    def send(self, msg_type, payload):
        self.channel.send(msg_type, payload)

    def expect(self, msg_type, decode):
        received, payload = self.channel.recv()
        assert received is msg_type
        return decode(payload)

    def list(self):
        self.send(MsgType.LIST, encode_list_request())
        return self.expect(MsgType.LIST, decode_list_reply)

    def request(self, target):
        self.send(MsgType.CHAT_REQ, encode_chat_req(target))

    def accept(self, requester, endpoint=ENDPOINT):
        self.send(MsgType.ACCEPT, encode_accept(requester, endpoint))

    def decline(self, requester):
        self.send(MsgType.DECLINE, encode_decline_request(requester))

    def end(self, sid):
        self.send(MsgType.END, encode_end(sid))

    def declined(self):
        return self.expect(MsgType.DECLINE, decode_decline_notice)

    def incoming(self):
        return self.expect(MsgType.INCOMING, decode_incoming)

    def approved(self):
        return self.expect(MsgType.APPROVED, decode_approved)

    def assert_closed(self):
        try:
            assert self.sock.recv(1) == b""
        except ConnectionResetError:
            pass

    def close(self):
        self.sock.close()


def quiet(*clients):
    """Check that nothing is waiting for the clients.

    Give the client that acted first: its reply shows the server has finished
    with its earlier messages, including any notices to the others.
    """
    for client in clients:
        client.list()


@pytest.fixture
def server_config(config):
    config["timeouts"]["chat_request_s"] = 3
    config["timeouts"]["expiry_sweep_s"] = 0.05
    return config


@pytest.fixture
def table(private_keys, server_config):
    return StateTable(
        private_keys["server"],
        chat_request_timeout_s=server_config["timeouts"]["chat_request_s"],
    )


@pytest.fixture
def start(server_config, table):
    """Return a function starting a server; all are stopped after the test."""
    servers = []

    def start_server(**kwargs):
        kwargs.setdefault("table", table)
        servers.append(RunningServer(server_config, **kwargs))
        return servers[-1]

    yield start_server
    for running in servers:
        running.shut_down()


@pytest.fixture
def server(start):
    return start()


@pytest.fixture
def login(server_config, private_keys):
    """Return a function logging a user in and waiting until it can be reached."""
    clients = []

    def log_in(uid):
        client = Client(server_config, uid, private_keys[uid])
        clients.append(client)
        client.list()  # answered only once the channel is registered
        return client

    yield log_in
    for client in clients:
        client.close()


def start_chat(requester, target):
    requester.request(target.uid)
    assert target.incoming() == requester.uid
    target.accept(requester.uid)
    sid = requester.approved()[0]
    assert target.approved()[0] == sid
    return sid


# Listing


def test_list_excludes_the_sender(server, login):
    alice = login("alice")
    assert alice.list() == []
    login("carol")
    login("bob")
    assert alice.list() == ["bob", "carol"]


def test_list_is_truncated(server, login, monkeypatch):
    alice, _, _ = login("alice"), login("bob"), login("carol")
    monkeypatch.setattr(server_module, "MAX_LIST_USERS", 1)
    assert alice.list() == ["bob"]


# Chat setup


def test_full_flow(server, login, table):
    alice, bob, carol = login("alice"), login("bob"), login("carol")
    alice.request("bob")
    assert bob.incoming() == "alice"
    assert carol.list() == []
    bob.accept("alice", ("peer-host.example", 9004))
    sid, peer, endpoint = alice.approved()
    assert (len(sid), peer, endpoint) == (SID_LEN, "bob", ("peer-host.example", 9004))
    assert bob.approved() == (sid, "alice", ("peer-host.example", 9004))
    assert table.state_of("alice") is table.state_of("bob") is BUSY
    quiet(bob, alice, carol)


def test_decline(server, login, table):
    alice, bob = login("alice"), login("bob")
    alice.request("bob")
    bob.incoming()
    bob.decline("alice")
    assert alice.declined() == "bob"
    quiet(bob, alice)
    assert table.state_of("alice") is table.state_of("bob") is IDLE


@pytest.mark.parametrize("target", ["alice", "dave", "nobody"])
def test_request_to_self_or_offline_user_refused(server, login, table, target):
    alice = login("alice")
    alice.request(target)
    assert alice.declined() == target
    assert table.state_of("alice") is IDLE


@pytest.mark.parametrize("accepted", [False, True])
def test_request_to_or_from_an_occupied_user_refused(server, login, table, accepted):
    alice, bob, carol = login("alice"), login("bob"), login("carol")
    if accepted:
        start_chat(alice, bob)
    else:
        alice.request("bob")
        bob.incoming()
    before = [table.state_of(uid) for uid in ("alice", "bob")]
    carol.request("bob")
    assert carol.declined() == "bob"
    alice.request("carol")
    assert alice.declined() == "carol"
    quiet(carol, bob, alice)
    assert [table.state_of(uid) for uid in ("alice", "bob")] == before


def test_unreachable_target_is_declined(server, login, table):
    alice = login("alice")
    table.set_online("dave")  # online, but with no connection to notify
    alice.request("dave")
    assert alice.declined() == "dave"
    assert table.state_of("alice") is table.state_of("dave") is IDLE
    quiet(alice)


def test_expiry_notifies_both_users(start, login, server_config, table):
    server_config["timeouts"]["chat_request_s"] = table.chat_request_timeout_s = 0.3
    start()
    alice, bob = login("alice"), login("bob")
    alice.request("bob")
    assert bob.incoming() == "alice"
    assert alice.declined() == "bob"
    assert bob.declined() == "alice"
    bob.accept("alice")
    assert bob.declined() == "alice"
    quiet(bob, alice)
    assert table.state_of("alice") is table.state_of("bob") is IDLE


@pytest.mark.parametrize("ender", [0, 1])
def test_end_returns_both_to_idle_without_forwarding(server, login, table, ender):
    pair = login("alice"), login("bob")
    sid = start_chat(*pair)
    pair[ender].end(sid)
    quiet(pair[ender], pair[1 - ender])
    assert table.state_of("alice") is table.state_of("bob") is IDLE


def test_two_pairs_at_the_same_time(server, login, table):
    alice, bob, carol, dave = (login(uid) for uid in ("alice", "bob", "carol", "dave"))
    alice.request("bob")
    carol.request("dave")
    assert bob.incoming() == "alice"
    assert dave.incoming() == "carol"
    dave.accept("carol", ("127.0.0.1", 9002))
    bob.accept("alice", ("127.0.0.1", 9001))
    first, second = alice.approved(), carol.approved()
    assert first[1:] == ("bob", ("127.0.0.1", 9001))
    assert second[1:] == ("dave", ("127.0.0.1", 9002))
    assert first[0] != second[0]
    assert bob.approved()[0] == first[0]
    assert dave.approved()[0] == second[0]
    alice.end(first[0])
    quiet(alice, bob, carol, dave)
    assert table.state_of("bob") is IDLE
    assert table.state_of("carol") is table.state_of("dave") is BUSY


# Disconnecting


@pytest.mark.parametrize("leaver", [0, 1], ids=["requester", "target"])
def test_disconnect_during_a_request(server, login, table, leaver):
    pair = login("alice"), login("bob")
    pair[0].request("bob")
    pair[1].incoming()
    pair[leaver].close()
    other = pair[1 - leaver]
    assert other.declined() == pair[leaver].uid
    quiet(other)
    assert table.state_of(other.uid) is IDLE
    assert table.state_of(pair[leaver].uid) is OFFLINE


@pytest.mark.parametrize("leaver", [0, 1])
def test_disconnect_during_a_session(server, login, table, leaver):
    pair = login("alice"), login("bob")
    start_chat(*pair)
    pair[leaver].close()
    wait_until(lambda: table.state_of(pair[leaver].uid) is OFFLINE)
    other = pair[1 - leaver]
    assert table.state_of(other.uid) is IDLE
    quiet(other)


def test_user_can_log_in_again_after_disconnecting(server, login, table):
    login("alice").close()
    wait_until(lambda: table.state_of("alice") is OFFLINE)
    bob = login("bob")
    alice = login("alice")
    bob.request("alice")
    assert alice.incoming() == "bob"


# Third parties


def test_third_user_cannot_use_another_request(server, login, table):
    alice, bob, carol = login("alice"), login("bob"), login("carol")
    alice.request("bob")
    bob.incoming()
    carol.accept("alice")
    assert carol.declined() == "alice"
    carol.accept("bob")
    assert carol.declined() == "bob"
    carol.decline("alice")
    alice.accept("bob")  # nor can the requester accept it
    assert alice.declined() == "bob"
    quiet(carol, alice, bob)
    assert table.state_of("alice") is table.state_of("bob") is PENDING
    bob.accept("alice")
    assert alice.approved()[1] == "bob"
    assert bob.approved()[1] == "alice"


def test_third_user_cannot_end_another_session(server, login, table):
    alice, bob, carol = login("alice"), login("bob"), login("carol")
    sid = start_chat(alice, bob)
    carol.end(sid)
    carol.end(bytes(SID_LEN))
    quiet(carol, alice, bob)
    assert table.state_of("alice") is table.state_of("bob") is BUSY


# Invalid input


INVALID = [
    (MsgType.LIST, b"x"),
    (MsgType.CHAT_REQ, b"garbage"),
    (MsgType.CHAT_REQ, pack_fields(b"../x")),
    (MsgType.ACCEPT, pack_fields(b"bob")),
    (MsgType.DECLINE, b""),
    (MsgType.END, pack_fields(b"short")),
    (MsgType.INCOMING, pack_fields(b"bob")),
    (MsgType.APPROVED, b""),
    (MsgType.DATA, b"hello"),
]


def test_invalid_messages_are_ignored_then_close_the_connection(server, login, table):
    alice, bob = login("alice"), login("bob")
    sid = start_chat(alice, bob)
    messages = (INVALID * 2)[:MAX_INVALID_MESSAGES]
    for message in messages[:-1]:
        alice.send(*message)
    assert alice.list() == []
    assert table.state_of("alice") is table.state_of("bob") is BUSY
    alice.send(*messages[-1])
    alice.assert_closed()
    assert table.state_of("alice") is OFFLINE
    assert not table.end_session(sid, "bob")
    quiet(bob)


@pytest.mark.parametrize("damage", ["tag", "replay", "length", "garbage"])
def test_bad_record_closes_only_that_connection(server, login, table, damage):
    alice, bob = login("alice"), login("bob")
    keys = alice.connection.keys
    seq = alice.channel.send_seq
    record = seal(keys.enc_a2b, keys.mac_a2b, MsgType.LIST, 0, seq, b"")
    if damage == "tag":
        record = record[:-1] + bytes([record[-1] ^ 1])
    elif damage == "replay":
        record = seal(keys.enc_a2b, keys.mac_a2b, MsgType.LIST, 0, seq - 1, b"")
    elif damage == "length":
        record = record[: HEADER_LEN - 4] + b"\xff\xff\xff\xff"
    else:
        record = b"\xff" * 80
    alice.sock.sendall(record)
    alice.assert_closed()
    assert table.state_of("alice") is OFFLINE
    assert bob.list() == []


def test_error_serving_one_client_does_not_affect_others(
    server, login, table, monkeypatch, caplog
):
    alice, bob = login("alice"), login("bob")
    real_list_idle = table.list_idle

    def list_idle(exclude=None):
        if exclude == "alice":
            raise RuntimeError("broken")
        return real_list_idle(exclude)

    monkeypatch.setattr(table, "list_idle", list_idle)
    with caplog.at_level(logging.ERROR, logger="server.server"):
        alice.send(MsgType.LIST, encode_list_request())
        alice.assert_closed()
    assert "error while serving" in caplog.text
    assert bob.list() == []
    assert login("carol").list() == ["bob"]


# Login


def test_duplicate_login_rejected_and_first_session_intact(
    server, login, server_config, private_keys
):
    alice, bob = login("alice"), login("bob")
    with pytest.raises(HandshakeError):
        ServerConnection(server_config, "alice", private_keys["alice"]).login()
    assert alice.list() == ["bob"]
    bob.request("alice")
    assert alice.incoming() == "bob"


def test_failed_logins_leave_the_server_running(server, login, server_config, private_keys):
    with pytest.raises(HandshakeError):
        ServerConnection(server_config, "alice", private_keys["mallory"]).login()
    with socket.create_connection(server.address, timeout=10) as sock:
        sock.sendall(b"\xff\xff\xff\xff")
    assert login("alice").list() == []


def test_login_cap(start, login, server_config, monkeypatch):
    server_config["limits"]["max_concurrent_logins"] = 1
    entered = threading.Event()
    real_handle_login = server_module.handle_login

    def handle_login(*args):
        entered.set()
        return real_handle_login(*args)

    monkeypatch.setattr(server_module, "handle_login", handle_login)
    server = start()
    with socket.create_connection(server.address, timeout=10) as silent:
        assert entered.wait(timeout=10)
        began = time.monotonic()
        with socket.create_connection(server.address, timeout=5) as refused:
            assert refused.recv(1) == b""
        assert time.monotonic() - began < server_config["timeouts"]["login_nonce_s"] / 2
        silent.shutdown(socket.SHUT_WR)
        assert silent.recv(1) == b""  # closed after its slot was released
    login("alice")
    login("bob")  # a successful login also releases its slot


# Sending


def test_registry_unregisters_only_the_same_channel():
    registry = ChannelRegistry()
    a, b = socket.socketpair()
    with a, b:
        old, new = (RecordChannel(a, (bytes(32),) * 2, (bytes(32),) * 2) for _ in range(2))
        assert not registry.send("alice", MsgType.LIST, b"")
        registry.register("alice", old)
        registry.register("alice", new)
        registry.unregister("alice", old)
        assert registry.send("alice", MsgType.LIST, b"")
        assert new.send_seq == 1
        registry.unregister("alice", new)
        assert not registry.send("alice", MsgType.LIST, b"")


def test_registry_send_to_a_closed_connection_returns_false():
    registry = ChannelRegistry()
    a, b = socket.socketpair()
    with a:
        b.close()
        registry.register("alice", RecordChannel(a, (bytes(32),) * 2, (bytes(32),) * 2))
        assert not registry.send("alice", MsgType.LIST, b"")
        assert not registry.send("alice", MsgType.LIST, b"")


def test_send_to_a_peer_that_stops_reading_times_out():
    registry = ChannelRegistry()
    a, b = socket.socketpair()
    with a, b:
        set_send_timeout(a, 1)
        registry.register("alice", RecordChannel(a, (bytes(32),) * 2, (bytes(32),) * 2))
        results = []

        def fill():
            while registry.send("alice", MsgType.LIST, bytes(60_000)):
                pass
            results.append("failed")

        thread = threading.Thread(target=fill, daemon=True)
        thread.start()
        thread.join(timeout=15)
        assert results == ["failed"]


# Server process


def test_keepalive_helper():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        with socket.create_connection(listener.getsockname()) as sock:
            enable_keepalive(sock, 120)
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
    a, b = socket.socketpair()
    with a, b:
        enable_keepalive(a, 120)
    enable_keepalive(a, 120)  # closed socket


def test_keepalive_helper_without_platform_options(monkeypatch):
    for name in ("TCP_KEEPIDLE", "TCP_KEEPALIVE", "TCP_KEEPINTVL", "TCP_KEEPCNT"):
        monkeypatch.delattr(socket, name, raising=False)
    with socket.socket() as sock:
        enable_keepalive(sock, 120)


def test_stopping_closes_connections(server, login, table):
    alice = login("alice")
    server.shut_down()
    alice.assert_closed()
    assert table.state_of("alice") is OFFLINE
    with pytest.raises(OSError):
        socket.create_connection(server.address, timeout=2).close()


def test_accept_failure_does_not_stop_the_server(start, login):
    class FlakyListener:
        def __init__(self):
            self.sock = socket.create_server(("127.0.0.1", 0))
            self.failures = 2

        def accept(self):
            if self.failures:
                self.failures -= 1
                raise OSError("accept failed")
            return self.sock.accept()

        def __getattr__(self, name):
            return getattr(self.sock, name)

    listener = FlakyListener()
    start(listener=listener)
    assert login("alice").list() == []
    assert listener.failures == 0


def write_server_key(directory, key):
    (directory / "server.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def test_server_loads_its_key(start, server_config, private_keys, keys_dir, tmp_path):
    for path in keys_dir.glob("*.pub.pem"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    write_server_key(tmp_path, private_keys["server"])
    server_config["keys_dir"] = str(tmp_path)
    start(table=None)
    client = Client(server_config, "alice", private_keys["alice"])
    try:
        assert client.list() == []
    finally:
        client.close()


def test_missing_server_key_is_a_clear_error(server_config, tmp_path):
    server_config["keys_dir"] = str(tmp_path)
    with pytest.raises(SystemExit, match="server.pem"):
        run_server(server_config)


def test_main_stops_on_keyboard_interrupt(monkeypatch):
    def interrupted(config):
        raise KeyboardInterrupt

    monkeypatch.setattr(server_module, "run_server", interrupted)
    server_module.main()
