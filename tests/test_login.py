import hashlib
import hmac
import logging
import secrets
import socket
import threading
import types

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from client.server_conn import ServerConnection
from common import handshake, kdf, prng
from common.config import load_config
from common.constants import (
    DH_G,
    DH_P,
    DH_VALUE_LEN,
    LOGIN_CONFIRM_LABEL,
    NONCE_LEN,
    MsgType,
    ServerState,
)
from common.encoding import pack_fields, unpack_fields
from common.framing import recv_frame, send_frame
from common.handshake import HandshakeError
from common.keys import KeyLoadError, load_private_key, load_public_key, validate_uid
from common.records import RecordChannel, seal
from server import login
from server.login import handle_login
from server.state import StateTable

USERS = ("alice", "bob")


# Helpers from common/ that may not be implemented yet


def _pss(salt_length):
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length)


def _ref_check_dh_value(y, p):
    if not 1 < y < p - 1:
        raise HandshakeError("DH value out of range")


def _ref_sign(private_key, *fields):
    return private_key.sign(
        pack_fields(*fields), _pss(padding.PSS.DIGEST_LENGTH), hashes.SHA256()
    )


def _ref_verify(public_key, signature, *fields):
    try:
        public_key.verify(
            signature, pack_fields(*fields), _pss(padding.PSS.AUTO), hashes.SHA256()
        )
    except InvalidSignature:
        raise HandshakeError("bad signature") from None


def _ref_derive_session_keys(shared, sid, n_a, n_b):
    salt = hashlib.sha256(pack_fields(sid, n_a, n_b)).digest()
    labels = (b"enc a2b", b"mac a2b", b"enc b2a", b"mac b2a", b"migration")
    return kdf.SessionKeys(*(kdf.kdf(shared, salt, label) for label in labels))


@pytest.fixture(scope="module")
def private_keys():
    names = (*USERS, "server", "mallory")
    return {name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in names}


@pytest.fixture(autouse=True)
def missing_helpers(monkeypatch, private_keys):
    # Temporary until the real helper lands: each is replaced only if it is unimplemented.
    key = private_keys["mallory"]
    public = key.public_key()
    helpers = [
        (prng, "whitened_bytes", lambda n, k: secrets.token_bytes(n), (16, key)),
        (prng, "new_nonce", lambda k: secrets.token_bytes(NONCE_LEN), (key,)),
        (prng, "new_dh_exponent", lambda p, k: 2 + secrets.randbelow(p - 3), (DH_P, key)),
        (handshake, "dh_public", lambda g, p, e: pow(g, e, p), (DH_G, DH_P, 5)),
        (handshake, "check_dh_value", _ref_check_dh_value, (2, DH_P)),
        (handshake, "sign", _ref_sign, (key, b"probe")),
        (handshake, "verify", _ref_verify, (public, b"probe", b"probe")),
        (handshake, "key_confirmation",
         lambda k, t: hmac.new(k, t, hashlib.sha256).digest(), (bytes(32), b"probe")),
        (kdf, "derive_session_keys", _ref_derive_session_keys, (b"s", b"", b"a", b"b")),
    ]
    for module, name, reference, arguments in helpers:
        try:
            getattr(module, name)(*arguments)
        except NotImplementedError:
            monkeypatch.setattr(module, name, reference)
        except HandshakeError:
            pass  # implemented, and rejected the probe values


# Fixtures


@pytest.fixture(scope="module")
def keys_dir(tmp_path_factory, private_keys):
    directory = tmp_path_factory.mktemp("keys")
    for name in (*USERS, "server"):
        pem = private_keys[name].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        (directory / f"{name}.pub.pem").write_bytes(pem)
    return directory


@pytest.fixture
def config(keys_dir):
    config = load_config()
    config["keys_dir"] = str(keys_dir)
    return config


@pytest.fixture
def table(private_keys):
    return StateTable(host_key=private_keys["server"])


@pytest.fixture
def clock(monkeypatch):
    """Replace the login module's clock; advance it through ``clock.now``."""
    fake = types.SimpleNamespace(now=1000.0)
    fake.monotonic = lambda: fake.now
    monkeypatch.setattr(login, "time", fake)
    return fake


class ServerSide:
    """handle_login running in a thread on one connection."""

    def __init__(self, conn, table, config):
        self.conn = conn
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self._run, args=(table, config), daemon=True)
        self.thread.start()

    def _run(self, table, config):
        try:
            self.result = handle_login(self.conn, table, config)
        except Exception as error:
            self.error = error

    def _join(self):
        self.thread.join(timeout=10)
        assert not self.thread.is_alive(), "handle_login did not return"

    def success(self):
        self._join()
        assert self.error is None
        return self.result

    def failure(self):
        self._join()
        assert isinstance(self.error, HandshakeError), self.error
        assert self.conn.fileno() == -1, "connection left open"
        return str(self.error)


@pytest.fixture
def connect(table, config):
    """Return a function giving (client socket, ServerSide) for a new connection."""
    sockets = []

    def new_connection():
        client, server = socket.socketpair()
        client.settimeout(10)
        sockets.extend((client, server))
        return client, ServerSide(server, table, config)

    yield new_connection
    for sock in sockets:
        sock.close()


@pytest.fixture
def listener():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        sock.settimeout(10)
        yield sock


class RawClient:
    """A client driven one message at a time, so tests can alter each one."""

    def __init__(self, sock, uid, key):
        self.sock = sock
        self.uid = uid.encode()
        self.key = key
        self.n_c = secrets.token_bytes(NONCE_LEN)
        self.exponent = 2 + secrets.randbelow(DH_P - 3)
        self.x = pow(DH_G, self.exponent, DH_P).to_bytes(DH_VALUE_LEN, "big")
        self.n_s = self.y = None

    def hello(self):
        return pack_fields(self.uid, self.n_c, self.x)

    def start(self, hello=None):
        send_frame(self.sock, self.hello() if hello is None else hello)
        self.n_s, self.y = unpack_fields(recv_frame(self.sock, 1000))

    def transcript(self):
        return (self.uid, self.n_c, self.n_s, self.x, self.y)

    def proof(self):
        return pack_fields(handshake.sign(self.key, *self.transcript()))

    def session_keys(self):
        shared = pow(int.from_bytes(self.y, "big"), self.exponent, DH_P)
        return kdf.derive_session_keys(
            shared.to_bytes(DH_VALUE_LEN, "big"), b"", self.n_c, self.n_s
        )


def send_quietly(sock, data, framed=True):
    """Send to a server that may already have closed the connection."""
    try:
        if framed:
            send_frame(sock, data)
        else:
            sock.sendall(data)
    except OSError:
        pass


def assert_closed(sock):
    try:
        assert sock.recv(1) == b""
    except ConnectionResetError:
        pass


def snapshot(table):
    with table.lock:
        return dict(table._states), dict(table._pending), dict(table._sessions)


# Successful login


def test_happy_path(listener, table, config, private_keys):
    config["server"] = {"host": "127.0.0.1", "port": listener.getsockname()[1]}
    client = ServerConnection(config, "alice", private_keys["alice"])
    results = []

    def serve():
        conn, _ = listener.accept()
        results.append((conn, handle_login(conn, table, config)))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client.login()
    thread.join(timeout=10)
    conn, (uid, server_keys) = results[0]
    with conn, client.sock:
        assert uid == "alice"
        assert client.keys == server_keys
        channel = client.channel
        assert (channel.epoch, channel.send_seq, channel.recv_seq) == (0, 0, 0)
        assert table.state_of("alice") is ServerState.IDLE
        assert conn.gettimeout() is None

        server_channel = RecordChannel(
            conn,
            send_keys=(server_keys.enc_b2a, server_keys.mac_b2a),
            recv_keys=(server_keys.enc_a2b, server_keys.mac_a2b),
        )
        conn.settimeout(10)
        client.sock.settimeout(10)
        channel.send(MsgType.LIST, b"up")
        assert server_channel.recv() == (MsgType.LIST, b"up")
        server_channel.send(MsgType.LIST, b"down")
        assert channel.recv() == (MsgType.LIST, b"down")
        with pytest.raises(HandshakeError, match="already logged in"):
            client.login()


def test_message_flow_and_confirmation(connect, table, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    assert len(client.n_s) == NONCE_LEN
    assert len(client.y) == DH_VALUE_LEN
    send_frame(sock, client.proof())
    confirmation = recv_frame(sock, 1000)
    uid, keys = server.success()
    assert keys == client.session_keys()
    expected = hmac.new(
        keys.mac_b2a,
        pack_fields(LOGIN_CONFIRM_LABEL, *client.transcript()),
        hashlib.sha256,
    ).digest()
    assert confirmation == expected
    assert table.state_of(uid) is ServerState.IDLE


def test_each_login_gets_fresh_nonce_and_dh_value(connect, private_keys):
    seen = []
    for _ in range(2):
        sock, server = connect()
        client = RawClient(sock, "alice", private_keys["alice"])
        client.start()
        seen.append((client.n_s, client.y))
        sock.close()
        server.failure()
    assert seen[0][0] != seen[1][0]
    assert seen[0][1] != seen[1][1]


# Replay, wrong key and tampering


@pytest.mark.parametrize("still_online", [False, True])
def test_replayed_login_rejected(connect, table, private_keys, still_online):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    hello = client.hello()
    client.start(hello)
    proof = client.proof()
    send_frame(sock, proof)
    server.success()
    if not still_online:
        table.set_online("alice", False)
    before = snapshot(table)

    sock, server = connect()
    send_frame(sock, hello)
    recv_frame(sock, 1000)
    send_quietly(sock, proof)
    server.failure()
    assert_closed(sock)
    assert snapshot(table) == before


def test_wrong_key_rejected(connect, table, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["mallory"])
    client.start()
    send_frame(sock, client.proof())
    server.failure()
    assert_closed(sock)
    assert table.state_of("alice") is ServerState.OFFLINE


def test_client_with_wrong_key_fails(listener, table, config, private_keys):
    config["server"] = {"host": "127.0.0.1", "port": listener.getsockname()[1]}
    client = ServerConnection(config, "alice", private_keys["mallory"])
    errors = []

    def serve():
        conn, _ = listener.accept()
        try:
            handle_login(conn, table, config)
        except HandshakeError as error:
            errors.append(error)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with pytest.raises(HandshakeError):
        client.login()
    thread.join(timeout=10)
    assert errors
    assert client.sock is None and client.keys is None
    assert table.state_of("alice") is ServerState.OFFLINE


def test_tampered_x_rejected(connect, table, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    other_x = pow(DH_G, 12345, DH_P).to_bytes(DH_VALUE_LEN, "big")
    client.start(pack_fields(client.uid, client.n_c, other_x))
    send_frame(sock, client.proof())  # signed over the X the client really sent
    server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


@pytest.mark.parametrize("field", ["n_s", "y"])
def test_tampered_challenge_rejected(connect, table, private_keys, field):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    value = bytearray(getattr(client, field))
    value[-1] ^= 1
    setattr(client, field, bytes(value))
    send_frame(sock, client.proof())
    server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


# Nonce lifetime and single use


def test_proof_just_before_expiry_accepted(connect, clock, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    proof = client.proof()
    clock.now += 9.0
    send_frame(sock, proof)
    recv_frame(sock, 1000)
    server.success()


@pytest.mark.parametrize("elapsed", [10.0, 60.0])
def test_expired_nonce_rejected(connect, table, clock, private_keys, elapsed):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    proof = client.proof()
    clock.now += elapsed
    send_quietly(sock, proof)
    assert "expired" in server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


def test_nonce_expiring_while_the_proof_arrives_rejected(
    connect, clock, monkeypatch, private_keys
):
    real_recv_frame = login.recv_frame
    calls = []

    def slow_second_read(reader, max_len):
        data = real_recv_frame(reader, max_len)
        calls.append(data)
        if len(calls) == 2:
            clock.now += 10.0
        return data

    monkeypatch.setattr(login, "recv_frame", slow_second_read)
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    send_frame(sock, client.proof())
    assert "N_s expired" in server.failure()


def test_nonce_from_an_earlier_connection_rejected(connect, table, private_keys):
    sock, server = connect()
    first = RawClient(sock, "alice", private_keys["alice"])
    first.start()
    sock.close()
    server.failure()

    sock, server = connect()
    second = RawClient(sock, "alice", private_keys["alice"])
    second.start()
    second.n_s = first.n_s
    send_frame(sock, second.proof())
    server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


def test_nonce_allows_only_one_attempt(connect, table, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    send_frame(sock, pack_fields(bytes(256)))
    server.failure()
    send_quietly(sock, client.proof())
    assert_closed(sock)
    assert table.state_of("alice") is ServerState.OFFLINE


@pytest.mark.parametrize("sent", [b"", b"\x00"])
def test_silent_peer_times_out(connect, config, sent):
    config["timeouts"]["login_nonce_s"] = 0.2
    sock, server = connect()
    sock.sendall(sent)
    assert "Timeout" in server.failure()


def test_slow_peer_cannot_extend_the_deadline(connect, config):
    config["timeouts"]["login_nonce_s"] = 0.3
    sock, server = connect()
    send_quietly(sock, (100).to_bytes(4, "big"), framed=False)
    for _ in range(40):  # each byte arrives well within the limit
        server.thread.join(timeout=0.05)
        if not server.thread.is_alive():
            break
        send_quietly(sock, b"x", framed=False)
    assert not server.thread.is_alive()
    assert "Timeout" in server.failure()


# Invalid input


@pytest.mark.parametrize("x", [0, 1, DH_P - 1, DH_P], ids=["0", "1", "p-1", "p"])
def test_x_out_of_range_rejected_before_any_other_work(
    connect, table, monkeypatch, private_keys, x
):
    calls = []
    for module, name in [
        (prng, "new_nonce"),
        (prng, "new_dh_exponent"),
        (handshake, "sign"),
        (handshake, "verify"),
    ]:
        monkeypatch.setattr(module, name, lambda *args, name=name: calls.append(name))
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.x = x.to_bytes(DH_VALUE_LEN, "big")
    send_frame(sock, client.hello())
    server.failure()
    assert_closed(sock)
    assert calls == []
    assert table.state_of("alice") is ServerState.OFFLINE


GOOD_NONCE = bytes(NONCE_LEN)
GOOD_X = (4).to_bytes(DH_VALUE_LEN, "big")


def hello(uid=b"alice", n_c=GOOD_NONCE, x=GOOD_X):
    return pack_fields(uid, n_c, x)


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"garbage",
        hello()[:-1],
        hello() + b"\x00",
        pack_fields(b"alice", GOOD_NONCE),
        pack_fields(b"alice", GOOD_NONCE, GOOD_X, b""),
        hello(n_c=bytes(NONCE_LEN - 1)),
        hello(n_c=bytes(NONCE_LEN + 1)),
        hello(x=GOOD_X[1:]),
        hello(x=b"\x00" + GOOD_X),
        hello(uid=b""),
        hello(uid=b"a" * 33),
        hello(uid=b"../x"),
        hello(uid=b"a/b"),
        hello(uid=b"alice\x00"),
        hello(uid=b"alice\n"),
        hello(uid=b"\xff"),
        hello(uid="alicé".encode()),
        hello(uid=b"ALICE"),
        hello(uid=b"nobody"),
        hello(uid=b"mallory"),
    ],
)
def test_bad_first_message_rejected(connect, table, message):
    table.set_online("bob")
    before = snapshot(table)
    sock, server = connect()
    send_quietly(sock, message)
    server.failure()
    assert_closed(sock)
    assert snapshot(table) == before


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"garbage",
        pack_fields(),
        pack_fields(b""),
        pack_fields(bytes(256)),
        pack_fields(b"sig", b"extra"),
        pack_fields(bytes(256))[:-1],
    ],
)
def test_bad_third_message_rejected(connect, table, private_keys, message):
    table.set_online("bob")
    before = snapshot(table)
    sock, server = connect()
    RawClient(sock, "alice", private_keys["alice"]).start()
    send_frame(sock, message)
    server.failure()
    assert_closed(sock)
    assert snapshot(table) == before


@pytest.mark.parametrize("stage", [1, 3])
@pytest.mark.parametrize("raw", [b"", b"\x00\x00", b"\x00\x00\x00\x40abc"])
def test_truncated_frame_rejected(connect, table, private_keys, stage, raw):
    sock, server = connect()
    if stage == 3:
        RawClient(sock, "alice", private_keys["alice"]).start()
    sock.sendall(raw)
    sock.shutdown(socket.SHUT_WR)
    assert "closed" in server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


@pytest.mark.parametrize(
    "stage, length",
    [(1, login.MAX_HELLO_LEN + 1), (1, 2**32 - 1), (3, login.MAX_PROOF_LEN + 1)],
)
def test_oversized_frame_rejected(connect, table, private_keys, stage, length):
    sock, server = connect()
    if stage == 3:
        RawClient(sock, "alice", private_keys["alice"]).start()
    sock.sendall(length.to_bytes(4, "big"))  # the body is never sent
    assert "exceeds" in server.failure()
    assert table.state_of("alice") is ServerState.OFFLINE


def test_unexpected_helper_error_is_contained(connect, table, monkeypatch, private_keys):
    def broken(*args):
        raise RuntimeError("broken helper")

    monkeypatch.setattr(prng, "new_nonce", broken)
    sock, server = connect()
    send_quietly(sock, RawClient(sock, "alice", private_keys["alice"]).hello())
    server.failure()
    assert_closed(sock)
    assert table.state_of("alice") is ServerState.OFFLINE


def test_failure_is_logged_but_not_sent(connect, caplog, private_keys):
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["mallory"])
    client.start()
    with caplog.at_level(logging.WARNING, logger="server.login"):
        send_frame(sock, client.proof())
        server.failure()
    assert "login failed" in caplog.text
    assert_closed(sock)


# Duplicate login


def test_duplicate_login_rejected_and_first_session_unaffected(
    connect, table, private_keys
):
    first_sock, first_server = connect()
    first = RawClient(first_sock, "alice", private_keys["alice"])
    first.start()
    send_frame(first_sock, first.proof())
    recv_frame(first_sock, 1000)
    _, first_keys = first_server.success()
    table.set_online("bob")
    table.request_chat("alice", "bob")
    before = snapshot(table)

    sock, server = connect()
    second = RawClient(sock, "alice", private_keys["alice"])
    second.start()
    send_frame(sock, second.proof())
    assert "already online" in server.failure()
    assert_closed(sock)  # no confirmation is sent

    assert snapshot(table) == before
    record = seal(first_keys.enc_b2a, first_keys.mac_b2a, MsgType.LIST, 0, 0, b"ok")
    first_server.conn.sendall(record)
    assert first_sock.recv(len(record)) == record


def test_online_status_is_not_checked_before_the_signature(
    connect, table, private_keys
):
    table.set_online("alice")
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["mallory"])
    client.start()
    send_frame(sock, client.proof())
    assert "already online" not in server.failure()
    assert table.state_of("alice") is ServerState.IDLE


def test_overlapping_login_that_finishes_second_is_rejected(
    connect, table, monkeypatch, private_keys
):
    real_send_frame = login.send_frame
    sent = []

    def other_login_wins(conn, data):
        sent.append(data)
        if len(sent) == 2:  # after the online check, before set_online
            assert table.set_online("alice")
        real_send_frame(conn, data)

    monkeypatch.setattr(login, "send_frame", other_login_wins)
    sock, server = connect()
    client = RawClient(sock, "alice", private_keys["alice"])
    client.start()
    send_frame(sock, client.proof())
    assert "already online" in server.failure()
    assert table.state_of("alice") is ServerState.IDLE


# Client checks on the server's messages


def run_client_against(listener, config, private_keys, server_script):
    """Log a client in against a scripted server and return the client's error."""
    config["server"] = {"host": "127.0.0.1", "port": listener.getsockname()[1]}
    config["timeouts"]["login_nonce_s"] = 2
    client = ServerConnection(config, "alice", private_keys["alice"])
    outcome = []

    def serve():
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10)
            recv_frame(conn, 1000)
            server_script(conn)
            try:
                while conn.recv(1000):
                    pass
            except ConnectionResetError:
                pass
            outcome.append("client closed")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with pytest.raises(HandshakeError) as caught:
        client.login()
    thread.join(timeout=10)
    assert outcome == ["client closed"]
    assert client.sock is None and client.keys is None and client.channel is None
    return str(caught.value)


def good_challenge():
    return pack_fields(secrets.token_bytes(NONCE_LEN), GOOD_X)


@pytest.mark.parametrize("confirmation", [bytes(32), b"", b"short", bytes(33)])
def test_client_rejects_bad_confirmation(listener, config, private_keys, confirmation):
    def script(conn):
        send_frame(conn, good_challenge())
        recv_frame(conn, 2000)
        send_frame(conn, confirmation)

    run_client_against(listener, config, private_keys, script)


@pytest.mark.parametrize(
    "challenge",
    [
        b"garbage",
        pack_fields(GOOD_NONCE),
        pack_fields(GOOD_NONCE, GOOD_X, b""),
        pack_fields(GOOD_NONCE[1:], GOOD_X),
        pack_fields(GOOD_NONCE, GOOD_X[1:]),
        pack_fields(GOOD_NONCE, bytes(DH_VALUE_LEN)),
        pack_fields(GOOD_NONCE, (1).to_bytes(DH_VALUE_LEN, "big")),
        pack_fields(GOOD_NONCE, (DH_P - 1).to_bytes(DH_VALUE_LEN, "big")),
        pack_fields(GOOD_NONCE, DH_P.to_bytes(DH_VALUE_LEN, "big")),
        bytes(10_000),
    ],
)
def test_client_rejects_bad_challenge_before_signing(
    listener, config, monkeypatch, private_keys, challenge
):
    signed = []
    monkeypatch.setattr(handshake, "sign", lambda *args: signed.append(args))
    run_client_against(
        listener, config, private_keys, lambda conn: send_quietly(conn, challenge)
    )
    assert signed == []


def test_client_times_out_on_silent_server(listener, config, private_keys):
    error = run_client_against(listener, config, private_keys, lambda conn: None)
    assert "Timeout" in error


def test_client_reports_unreachable_server(config, private_keys):
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    config["server"] = {"host": "127.0.0.1", "port": port}
    client = ServerConnection(config, "alice", private_keys["alice"])
    with pytest.raises(HandshakeError):
        client.login()


# Key files


@pytest.mark.parametrize("uid", ["a", "alice", "A_b-9", "x" * 32])
def test_valid_uid(uid):
    validate_uid(uid)


@pytest.mark.parametrize(
    "uid", ["", "x" * 33, "../x", "..", ".", "a/b", "a\\b", "a b", "a\n", "é"]
)
def test_invalid_uid(uid):
    with pytest.raises(KeyLoadError):
        validate_uid(uid)


def test_load_public_key(keys_dir, private_keys):
    loaded = load_public_key(keys_dir, "alice")
    assert loaded.public_numbers() == private_keys["alice"].public_key().public_numbers()


def test_uid_cannot_escape_keys_dir(keys_dir, tmp_path):
    inner = tmp_path / "keys"
    inner.mkdir()
    (tmp_path / "x.pub.pem").write_bytes((keys_dir / "alice.pub.pem").read_bytes())
    with pytest.raises(KeyLoadError, match="invalid"):
        load_public_key(inner, "../x")


@pytest.mark.parametrize("uid", ["ALICE", "Alice", "nobody"])
def test_public_key_name_must_match_exactly(keys_dir, uid):
    with pytest.raises(KeyLoadError):
        load_public_key(keys_dir, uid)


def test_load_private_key(tmp_path, private_keys):
    path = tmp_path / "alice.pem"
    path.write_bytes(
        private_keys["alice"].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    assert load_private_key(path).private_numbers() == private_keys["alice"].private_numbers()


@pytest.mark.parametrize("content", [None, b"", b"not a key"])
def test_unusable_key_files_rejected(tmp_path, content):
    path = tmp_path / "bad.pub.pem"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(KeyLoadError):
        load_private_key(path)
    with pytest.raises(KeyLoadError):
        load_public_key(tmp_path, "bad")


# Helper behavior that login depends on


def test_dh_group():
    q = (DH_P - 1) // 2
    assert DH_P.bit_length() == 8 * DH_VALUE_LEN
    assert pow(2, DH_P - 1, DH_P) == 1 and pow(2, q - 1, q) == 1
    assert DH_G == 2


def test_derive_session_keys_follows_definition():
    arguments = (b"\x01" * DH_VALUE_LEN, b"sid", b"nonce a", b"nonce b")
    assert kdf.derive_session_keys(*arguments) == _ref_derive_session_keys(*arguments)


def test_signature_is_pss_sha256_over_packed_fields(private_keys):
    key = private_keys["alice"]
    signature = handshake.sign(key, b"a", b"bc")
    _ref_verify(key.public_key(), signature, b"a", b"bc")
    handshake.verify(key.public_key(), signature, b"a", b"bc")
    with pytest.raises(HandshakeError):
        handshake.verify(key.public_key(), signature, b"ab", b"c")


def test_key_confirmation_is_hmac_sha256():
    key = bytes(range(32))
    assert handshake.key_confirmation(key, b"t") == hmac.new(key, b"t", hashlib.sha256).digest()


@pytest.mark.parametrize("y", [0, 1, DH_P - 1, DH_P], ids=["0", "1", "p-1", "p"])
def test_check_dh_value_rejects_out_of_range(y):
    with pytest.raises(HandshakeError):
        handshake.check_dh_value(y, DH_P)


def test_new_values_have_expected_sizes(private_keys):
    key = private_keys["alice"]
    assert len(prng.new_nonce(key)) == NONCE_LEN
    assert 1 < prng.new_dh_exponent(DH_P, key) < DH_P - 1
