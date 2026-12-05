import socket
import threading
import time

import pytest

import client.server_conn as server_conn_module
from client.server_conn import (
    ChatApproval,
    Disconnected,
    Incoming,
    ServerConnection,
    ServerConnectionError,
    Withdrawn,
)
from common.constants import SID_LEN, MsgType, ServerState
from common.messages import (
    decode_chat_req,
    decode_end,
    encode_approved,
    encode_decline_notice,
    encode_incoming,
    encode_list_reply,
)
from common.records import RecordChannel
from server.login import handle_login

pytestmark = pytest.mark.usefixtures("missing_helpers")

ENDPOINT = ("127.0.0.1", 9001)
SID = bytes(range(SID_LEN))


class Call:
    """A function running in its own thread."""

    def __init__(self, function, *args):
        self.value = self.error = None
        self.thread = threading.Thread(target=self._run, args=(function, args), daemon=True)
        self.thread.start()

    def _run(self, function, args):
        try:
            self.value = function(*args)
        except Exception as error:
            self.error = error

    def pending(self):
        self.thread.join(timeout=0.05)
        return self.thread.is_alive()

    def result(self):
        self.thread.join(timeout=10)
        assert not self.thread.is_alive(), "call did not return"
        if self.error is not None:
            raise self.error
        return self.value


@pytest.fixture
def connect(server_config, private_keys):
    """Return a function logging a user in and waiting until it can be reached."""
    connections = []

    def log_in(uid):
        connection = ServerConnection(server_config, uid, private_keys[uid])
        connections.append(connection)
        connection.login()
        connection.list_idle()  # answered only once the server can reach the user
        return connection

    yield log_in
    for connection in connections:
        connection.close()


@pytest.fixture
def scripted(config, table, private_keys):
    """A logged-in connection and the server's end of its channel, driven by the test."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)
        config["server"] = {"host": "127.0.0.1", "port": listener.getsockname()[1]}
        connection = ServerConnection(config, "alice", private_keys["alice"])
        login = Call(connection.login)
        conn, _ = listener.accept()
        _, keys = handle_login(conn, table, config)
        login.result()
    conn.settimeout(10)
    channel = RecordChannel(
        conn,
        send_keys=(keys.enc_b2a, keys.mac_b2a),
        recv_keys=(keys.enc_a2b, keys.mac_a2b),
    )
    with conn:
        yield connection, channel
        connection.close()


def start_chat(requester, target, endpoint=ENDPOINT):
    call = Call(requester.request_chat, target.uid)
    assert target.next_event(timeout=10) == Incoming(requester.uid)
    accepted = target.accept(requester.uid, endpoint)
    return call.result(), accepted


def all_calls(connection):
    return [
        connection.list_idle,
        lambda: connection.request_chat("bob"),
        lambda: connection.accept("bob", ENDPOINT),
        lambda: connection.decline("bob"),
        lambda: connection.report_end(SID),
    ]


def assert_unusable(connection):
    for call in all_calls(connection):
        with pytest.raises(ServerConnectionError):
            Call(call).result()


# Listing and chat setup


def test_list_idle_follows_logins_and_logouts(server, connect, wait_until):
    alice = connect("alice")
    assert alice.list_idle() == []
    carol = connect("carol")
    bob = connect("bob")
    assert alice.list_idle() == ["bob", "carol"]
    assert bob.list_idle() == ["alice", "carol"]
    carol.close()
    wait_until(lambda: alice.list_idle() == ["bob"])


def test_full_flow(server, connect):
    alice, bob = connect("alice"), connect("bob")
    call = Call(alice.request_chat, "bob")
    assert bob.next_event(timeout=10) == Incoming("alice")
    assert call.pending()
    accepted = bob.accept("alice", ("peer-host", 9004))
    requested = call.result()
    assert len(requested.sid) == SID_LEN
    assert requested == ChatApproval(requested.sid, "bob", ("peer-host", 9004))
    assert accepted == ChatApproval(requested.sid, "alice", ("peer-host", 9004))
    assert alice.next_event(timeout=0) is None
    assert bob.next_event(timeout=0) is None


def test_decline(server, connect):
    alice, bob = connect("alice"), connect("bob")
    call = Call(alice.request_chat, "bob")
    bob.next_event(timeout=10)
    bob.decline("alice")
    assert call.result() is None
    assert alice.next_event(timeout=0) is None
    assert all(approval.peer_id for approval in start_chat(alice, bob))


@pytest.mark.parametrize("target", ["alice", "dave", "nobody"])
def test_request_to_self_or_offline_user_returns_none(server, connect, target):
    alice = connect("alice")
    assert Call(alice.request_chat, target).result() is None
    assert alice.next_event(timeout=0) is None


def test_request_to_a_busy_user_returns_none(server, connect):
    alice, bob, carol = connect("alice"), connect("bob"), connect("carol")
    start_chat(alice, bob)
    assert Call(carol.request_chat, "bob").result() is None
    assert carol.list_idle() == []


def test_expiry(start, connect, server_config, table):
    server_config["timeouts"]["chat_request_s"] = table.chat_request_timeout_s = 0.3
    start()
    alice, bob = connect("alice"), connect("bob")
    call = Call(alice.request_chat, "bob")
    assert bob.next_event(timeout=10) == Incoming("alice")
    assert call.result() is None
    assert bob.next_event(timeout=10) == Withdrawn("alice")
    assert Call(bob.accept, "alice", ENDPOINT).result() is None
    assert bob.list_idle() == ["alice"]
    assert bob.next_event(timeout=0) is None


def test_request_times_out_and_a_late_approval_is_ended(
    server, connect, server_config, table, monkeypatch, wait_until
):
    alice, bob = connect("alice"), connect("bob")
    monkeypatch.setattr(server_conn_module, "REQUEST_MARGIN_S", 0.1)
    server_config["timeouts"]["chat_request_s"] = 0.1  # shorter than the server's
    assert Call(alice.request_chat, "bob").result() is None
    assert bob.next_event(timeout=10) == Incoming("alice")
    assert bob.accept("alice", ENDPOINT) is not None
    wait_until(lambda: table.state_of("alice") is table.state_of("bob") is ServerState.IDLE)
    assert alice.list_idle() == ["bob"]


@pytest.mark.parametrize("ender", [0, 1])
def test_report_end_returns_both_users_to_idle(server, connect, wait_until, ender):
    alice, bob, carol = connect("alice"), connect("bob"), connect("carol")
    approval, _ = start_chat(alice, bob)
    assert carol.list_idle() == []
    (alice, bob)[ender].report_end(approval.sid)
    wait_until(lambda: carol.list_idle() == ["alice", "bob"])


def test_two_pairs_at_the_same_time(server, connect):
    alice, bob, carol, dave = (connect(uid) for uid in ("alice", "bob", "carol", "dave"))
    first = Call(start_chat, alice, bob, ("127.0.0.1", 9001))
    second = Call(start_chat, carol, dave, ("127.0.0.1", 9002))
    (a, b), (c, d) = first.result(), second.result()
    assert a.sid == b.sid and c.sid == d.sid and a.sid != c.sid
    assert (a.peer_id, b.peer_id, c.peer_id, d.peer_id) == ("bob", "alice", "dave", "carol")
    assert (a.endpoint, c.endpoint) == (("127.0.0.1", 9001), ("127.0.0.1", 9002))


def test_concurrent_calls_get_their_own_replies(server, connect):
    alice, bob = connect("alice"), connect("bob")
    waiting = Call(alice.request_chat, "bob")
    assert bob.next_event(timeout=10) == Incoming("alice")
    lists = [Call(alice.list_idle) for _ in range(8)]
    refused = Call(alice.request_chat, "dave")
    assert [call.result() for call in lists] == [[]] * 8
    assert refused.result() is None
    assert waiting.pending()
    bob.accept("alice", ENDPOINT)
    assert waiting.result().peer_id == "bob"


# Validation


@pytest.mark.parametrize(
    "method, arguments",
    [
        ("request_chat", ("../x",)),
        ("request_chat", ("",)),
        ("request_chat", (None,)),
        ("accept", ("a b", ENDPOINT)),
        ("accept", ("bob", ("bad host", 9001))),
        ("accept", ("bob", ("127.0.0.1", 0))),
        ("accept", ("bob", None)),
        ("decline", ("x" * 33,)),
        ("report_end", (b"short",)),
    ],
)
def test_invalid_arguments_send_nothing(server, connect, method, arguments):
    alice, _ = connect("alice"), connect("bob")
    sent = alice.channel.send_seq
    with pytest.raises(ServerConnectionError):
        Call(getattr(alice, method), *arguments).result()
    assert alice.channel.send_seq == sent
    assert alice.list_idle() == ["bob"]


# Events and routing


def test_other_messages_do_not_disturb_a_waiting_call(scripted):
    connection, server = scripted
    call = Call(connection.request_chat, "bob")
    msg_type, payload = server.recv()
    assert (msg_type, decode_chat_req(payload)) == (MsgType.CHAT_REQ, "bob")
    server.send(MsgType.INCOMING, encode_incoming("carol"))
    server.send(MsgType.DECLINE, encode_decline_notice("carol"))
    server.send(MsgType.DECLINE, encode_decline_notice("carol"))
    server.send(MsgType.LIST, encode_list_reply(["dave"]))  # nobody asked
    server.send(MsgType.DATA, b"unexpected")
    assert call.pending()
    server.send(MsgType.APPROVED, encode_approved(SID, "bob", ENDPOINT))
    assert call.result() == ChatApproval(SID, "bob", ENDPOINT)
    events = [connection.next_event(timeout=10) for _ in range(3)]
    assert events == [Incoming("carol"), Withdrawn("carol"), Withdrawn("carol")]
    server.send(MsgType.DECLINE, encode_decline_notice("bob"))  # late duplicate
    assert connection.next_event(timeout=10) == Withdrawn("bob")


def test_replies_are_matched_by_peer(scripted):
    connection, server = scripted
    to_bob = Call(connection.request_chat, "bob")
    to_carol = Call(connection.request_chat, "carol")
    server.recv()
    server.recv()
    server.send(MsgType.APPROVED, encode_approved(SID, "carol", ENDPOINT))
    assert to_carol.result().peer_id == "carol"
    assert to_bob.pending()
    server.send(MsgType.DECLINE, encode_decline_notice("bob"))
    assert to_bob.result() is None


def test_unclaimed_approval_is_ended(scripted):
    connection, server = scripted
    server.send(MsgType.APPROVED, encode_approved(SID, "bob", ENDPOINT))
    msg_type, payload = server.recv()
    assert (msg_type, decode_end(payload)) == (MsgType.END, SID)
    assert connection.next_event(timeout=0) is None


def test_unread_events_do_not_block_replies(scripted):
    connection, server = scripted
    for _ in range(500):
        server.send(MsgType.INCOMING, encode_incoming("bob"))
    call = Call(connection.list_idle)
    server.recv()
    server.send(MsgType.LIST, encode_list_reply(["bob"]))
    assert call.result() == ["bob"]
    assert [connection.next_event(timeout=0) for _ in range(500)] == [Incoming("bob")] * 500


def test_next_event_timeout(server, connect):
    began = time.monotonic()
    assert connect("alice").next_event(timeout=0.1) is None
    assert time.monotonic() - began >= 0.09


# Losing the connection


@pytest.mark.parametrize("cause", ["server stops", "connection drops", "close"])
@pytest.mark.parametrize("waiting_for", ["list_idle", "request_chat", "accept"])
def test_losing_the_connection_ends_waiting_calls(
    server, connect, table, monkeypatch, cause, waiting_for
):
    alice, bob = connect("alice"), connect("bob")
    release = threading.Event()
    entered = threading.Event()

    def stall(*args, **kwargs):
        entered.set()
        release.wait(timeout=10)

    if waiting_for == "request_chat":
        call = Call(alice.request_chat, "bob")
        assert bob.next_event(timeout=10) == Incoming("alice")
    else:
        monkeypatch.setattr(table, "list_idle" if waiting_for == "list_idle" else "accept", stall)
        arguments = () if waiting_for == "list_idle" else ("bob", ENDPOINT)
        call = Call(getattr(alice, waiting_for), *arguments)
        assert entered.wait(timeout=10)
    assert call.pending()

    began = time.monotonic()
    if cause == "server stops":
        stopping = Call(server.shut_down)
    elif cause == "connection drops":
        alice.sock.shutdown(socket.SHUT_RDWR)
    else:
        alice.close()
    with pytest.raises(ServerConnectionError):
        call.result()
    assert time.monotonic() - began < 2
    assert alice.next_event(timeout=10) == Disconnected()
    with pytest.raises(ServerConnectionError):
        alice.next_event(timeout=10)
    assert_unusable(alice)
    release.set()
    if cause == "server stops":
        stopping.result()


@pytest.mark.parametrize("damage", ["tampered record", "bad payload", "closed"])
def test_bad_input_from_the_server_disconnects(scripted, damage):
    connection, server = scripted
    call = Call(connection.list_idle)
    server.recv()
    if damage == "tampered record":
        server.sock.sendall(bytes(80))
    elif damage == "bad payload":
        server.send(MsgType.LIST, b"garbage")
    else:
        server.sock.shutdown(socket.SHUT_RDWR)
    with pytest.raises(ServerConnectionError):
        call.result()
    assert connection.next_event(timeout=10) == Disconnected()
    assert_unusable(connection)


def test_events_queued_before_disconnecting_are_kept(scripted):
    connection, server = scripted
    server.send(MsgType.INCOMING, encode_incoming("bob"))
    server.sock.shutdown(socket.SHUT_RDWR)
    connection._thread.join(timeout=10)
    assert connection.next_event() == Incoming("bob")
    assert connection.next_event() == Disconnected()
    with pytest.raises(ServerConnectionError):
        connection.next_event()


def test_waiting_for_events_ends_for_every_caller(server, connect):
    alice = connect("alice")
    calls = [Call(alice.next_event) for _ in range(3)]
    assert all(call.pending() for call in calls)
    alice.close()
    for call in calls:
        call.thread.join(timeout=10)
        assert not call.thread.is_alive()
    assert [call.value for call in calls if call.error is None] == [Disconnected()]
    assert sum(isinstance(call.error, ServerConnectionError) for call in calls) == 2


def test_failed_send_disconnects(server, connect, monkeypatch):
    alice = connect("alice")

    def fail(*args):
        raise BrokenPipeError("gone")

    monkeypatch.setattr(alice.channel, "send", fail)
    with pytest.raises(ServerConnectionError, match="send failed"):
        alice.list_idle()
    assert alice.next_event(timeout=10) == Disconnected()


# Closing


def test_close_is_idempotent_and_stops_the_thread(server, connect, table, wait_until):
    alice = connect("alice")
    assert alice._thread.is_alive()
    calls = [Call(alice.close) for _ in range(8)]
    for call in calls:
        call.result()
    alice.close()
    assert not alice._thread.is_alive()
    assert alice.sock.fileno() == -1
    assert alice.next_event() == Disconnected()
    with pytest.raises(ServerConnectionError):
        alice.next_event()
    assert_unusable(alice)
    with pytest.raises(ServerConnectionError):
        alice.login()
    wait_until(lambda: table.state_of("alice") is ServerState.OFFLINE)


def test_methods_before_login_raise(config, private_keys):
    connection = ServerConnection(config, "alice", private_keys["alice"])
    assert_unusable(connection)
    with pytest.raises(ServerConnectionError):
        connection.next_event(timeout=0)


def test_close_before_login(config, private_keys):
    connection = ServerConnection(config, "alice", private_keys["alice"])
    connection.close()
    connection.close()
    with pytest.raises(ServerConnectionError):
        connection.login()
    assert_unusable(connection)
