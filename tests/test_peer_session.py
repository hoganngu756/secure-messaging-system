import copy
import socket
import threading
import time

import pytest

from client.mtd.migration import (
    EndpointGuard, MigrationError, _Pending, _send_until, encode_mig_req, next_keys,
    resume_proof,
)
from client.mtd.monitor import RiskMonitor
from client.mtd.pool import EndpointPool
from common import prng
from common.constants import MsgType, SessionState
from common.records import RecordChannel, RecordError
from tests.peer_helpers import free_endpoint, free_pool, run_pair


class Receiver:

    def __init__(self, session):
        self.session = session
        self.items = []
        self.error = None
        self.done = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            while True:
                msg_type, payload = self.session.recv()
                self.items.append((msg_type, payload))
                if msg_type is MsgType.CLOSE:
                    return
        except Exception as error:
            self.error = error
        finally:
            self.done.set()

    def texts(self):
        return [payload for msg_type, payload in self.items if msg_type is MsgType.DATA]


@pytest.fixture
def pair(peer_config, private_keys):
    a, b = run_pair(peer_config, private_keys)
    yield a, b
    a.close()
    b.close()


def wait_until(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.02)


def test_messages_both_ways_and_close(pair):
    a, b = pair
    ra, rb = Receiver(a), Receiver(b)
    for i in range(5):
        a.send(f"to bob {i}".encode())
        b.send(f"to alice {i}".encode())
    wait_until(lambda: len(rb.texts()) == 5 and len(ra.texts()) == 5)
    assert rb.texts() == [f"to bob {i}".encode() for i in range(5)]
    a.close()
    rb.done.wait(5)
    assert rb.items[-1][0] is MsgType.CLOSE
    assert b.state is SessionState.CLOSED


def test_no_plaintext_on_the_wire(pair):
    a, b = pair
    captured = bytearray()
    original = b.channel.sock.recv

    def spy(n, *args):
        data = original(n, *args)
        captured.extend(data)
        return data

    b.channel.sock = type("Spy", (), {"recv": staticmethod(spy),
                                      "sendall": b.channel.sock.sendall})()
    secret = b"meet at the library at 9"
    a.send(secret)
    assert b.recv() == (MsgType.DATA, secret)
    assert captured and secret not in bytes(captured)


def test_tampered_record_is_rejected(pair):
    a, b = pair
    real = a.channel.sock
    a.channel.sock = type("Flip", (), {
        "sendall": staticmethod(lambda data: real.sendall(
            data[:20] + bytes([data[20] ^ 1]) + data[21:]))})()
    a.send(b"pay alice 10 dollars")
    with pytest.raises(RecordError, match="bad tag"):
        b.recv()


def test_replayed_record_is_rejected(pair):
    a, b = pair
    real = a.channel.sock
    sent = []
    a.channel.sock = type("Copy", (), {
        "sendall": staticmethod(lambda data: (sent.append(data), real.sendall(data)))})()
    a.send(b"first")
    assert b.recv() == (MsgType.DATA, b"first")
    real.sendall(sent[0])
    with pytest.raises(RecordError, match="unexpected seq"):
        b.recv()


def test_fabricated_record_is_rejected(pair):
    _, b = pair
    a_sock = pair[0].channel.sock
    a_sock.sendall(bytes(17 + 5 + 32))
    with pytest.raises(RecordError):
        b.recv()


def test_migration_keeps_the_session_and_closes_the_old_endpoint(pair):
    a, b = pair
    ra, rb = Receiver(a), Receiver(b)
    old = b.endpoint
    a.send(b"before")
    wait_until(lambda: rb.texts() == [b"before"])
    assert b.migrator.migrate("test")
    wait_until(lambda: a.epoch == b.epoch == 1)
    assert a.epoch == b.epoch == 1
    assert b.endpoint != old and a.endpoint == b.endpoint
    with pytest.raises(OSError):
        socket.create_connection(old, timeout=1).close()
    a.send(b"after")
    b.send(b"reply")
    wait_until(lambda: rb.texts() == [b"before", b"after"] and ra.texts() == [b"reply"])
    assert a.keys == b.keys and a.keys != b.keys.__class__(*([bytes(32)] * 5))


def test_several_migrations_without_losing_messages(pair):
    a, b = pair
    ra, rb = Receiver(a), Receiver(b)
    stop = threading.Event()
    sent_a, sent_b = [], []

    def chatter():
        i = 0
        while not stop.is_set():
            a.send(f"a{i}".encode())
            sent_a.append(f"a{i}".encode())
            b.send(f"b{i}".encode())
            sent_b.append(f"b{i}".encode())
            i += 1
            time.sleep(0.01)

    thread = threading.Thread(target=chatter, daemon=True)
    thread.start()
    try:
        wait_until(lambda: sent_a and sent_b)
        for _ in range(4):
            assert b.migrator.migrate("test")
    finally:
        stop.set()
        thread.join(10)
    assert not thread.is_alive()
    wait_until(lambda: rb.texts() == sent_a and ra.texts() == sent_b)
    assert a.epoch == b.epoch == 4
    assert rb.error is None and ra.error is None


def test_migration_uses_the_available_endpoint(pair, monkeypatch):
    a, b = pair
    Receiver(a)
    rb = Receiver(b)
    candidates = [endpoint for endpoint in b.pool.endpoints if endpoint != b.endpoint]
    busy = [socket.create_server(endpoint) for endpoint in candidates[:-1]]

    def first_eligible(pool, exclude=None, random_bytes=None):
        return next(endpoint for endpoint in pool.endpoints if endpoint != exclude)

    monkeypatch.setattr(EndpointPool, "pick", first_eligible)
    try:
        assert b.migrator.migrate("test")
        wait_until(lambda: a.endpoint == b.endpoint == candidates[-1])
        a.send(b"after migration past busy ports")
        wait_until(lambda: rb.texts() == [b"after migration past busy ports"])
    finally:
        for listener in busy:
            listener.close()


def test_scheduled_migration_keeps_chat_working(peer_config, private_keys):
    peer_config["mtd"]["migration_interval_s"] = 1
    peer_config["risk"]["window_s"] = 0.1
    a, b = run_pair(peer_config, private_keys)
    try:
        ra, rb = Receiver(a), Receiver(b)
        old = b.endpoint
        wait_until(lambda: b.epoch >= 1)
        assert b.endpoint != old and a.epoch == b.epoch
        with pytest.raises(OSError):
            socket.create_connection(old, timeout=1).close()
        a.send(b"after scheduled move")
        b.send(b"reply after scheduled move")
        wait_until(lambda: rb.texts() == [b"after scheduled move"]
                   and ra.texts() == [b"reply after scheduled move"])
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize("pairs", [
    [("alice", "bob")],
    [("alice", "bob"), ("carol", "dave")],
])
def test_real_clients_chat_migrate_and_start_another_chat(server, private_keys, pairs):
    from client.cli import Client
    from common.constants import ServerState

    config = copy.deepcopy(server.config)
    config["mtd"].update(endpoint_pool=free_pool(), migration_interval_s=1,
                         migration_jitter_s=0)
    config["risk"]["window_s"] = 0.1
    output = {uid: [] for pair in pairs for uid in pair}
    clients = {uid: Client(config, uid, private_keys[uid], out=output[uid].append)
               for uid in output}
    try:
        for client in clients.values():
            client.login()
        for number in range(2):
            for lines in output.values():
                lines.clear()
            for a, b in pairs:
                clients[a].handle(f"chat {b}")
            wait_until(lambda: all(any(f"{a} wants to chat" in line for line in output[b])
                                   for a, b in pairs))
            for a, b in pairs:
                clients[b].handle(f"accept {a}")
            wait_until(lambda: all(f"connected to {b}" in output[a]
                                   and f"connected to {a}" in output[b] for a, b in pairs))
            for a, b in pairs:
                clients[a].handle(f"send hello {number}")
            wait_until(lambda: all(f"{a}: hello {number}" in output[b] for a, b in pairs))
            wait_until(lambda: all((chat := clients[b]._active_chat()) is not None
                                   and chat.session.epoch >= 1 for _, b in pairs))
            for a, b in pairs:
                clients[b].handle("send reply after moving")
            wait_until(lambda: all(f"{b}: reply after moving" in output[a] for a, b in pairs))
            for i, (a, b) in enumerate(pairs):
                clients[a].handle("close")
                wait_until(lambda: f"session with {a} ended" in output[b])
                if i + 1 < len(pairs):
                    other_a, other_b = pairs[i + 1]
                    clients[other_a].handle("send the other chat is still working")
                    wait_until(lambda: f"{other_a}: the other chat is still working"
                               in output[other_b])
            wait_until(lambda: all(server.table.state_of(uid) is ServerState.IDLE
                                   for uid in output))
    finally:
        for client in clients.values():
            client.quit()



def test_close_during_handshake_guard_setup_releases_the_listener(
    peer_config, private_keys, monkeypatch
):
    from client import peer_session

    original = peer_session.EndpointGuard
    entered, release, close_started, close_finished = (threading.Event() for _ in range(4))
    captured, sessions = [], []

    def pause_guard_setup(listener, session):
        guard = original(listener, session)
        captured.append((session, guard))
        entered.set()
        assert release.wait(5)
        return guard

    monkeypatch.setattr(peer_session, "EndpointGuard", pause_guard_setup)
    setup = threading.Thread(target=lambda: sessions.extend(run_pair(peer_config, private_keys)),
                             daemon=True)
    setup.start()
    closer = None
    try:
        assert entered.wait(5)
        session, guard = captured[0]

        def close():
            close_started.set()
            session.close()
            close_finished.set()

        closer = threading.Thread(target=close, daemon=True)
        closer.start()
        assert close_started.wait(1)
        close_finished.wait(0.1)
        release.set()
        setup.join(5)
        closer.join(5)
        assert not setup.is_alive() and not closer.is_alive()
        assert session.closed and session.state is SessionState.CLOSED
        assert guard.listener.fileno() == -1
    finally:
        release.set()
        setup.join(5)
        if closer is not None:
            closer.join(5)
        for session in sessions:
            session.close()
        for _, guard in captured:
            guard.close()


def test_epoch_keys_change_on_migration(pair):
    a, b = pair
    Receiver(a), Receiver(b)
    before = b.keys
    assert b.migrator.migrate("test")
    assert b.keys != before


@pytest.mark.parametrize("closing_side", ["initiator", "responder"])
@pytest.mark.parametrize("stage", ["begin_switch", "switch_to"])
def test_close_during_migration_does_not_reopen_the_session(
    pair, monkeypatch, closing_side, stage
):
    a, b = pair
    b.migrator.attempt_s = 1.0
    Receiver(a), Receiver(b)
    closing = a if closing_side == "initiator" else b
    entered, release = threading.Event(), threading.Event()
    incoming = []
    original = getattr(closing, stage)

    def pause_before_switch(*args):
        if stage == "switch_to":
            incoming.append(args[0])
        entered.set()
        assert release.wait(5)
        return original(*args)

    monkeypatch.setattr(closing, stage, pause_before_switch)
    thread = threading.Thread(target=b.migrator.migrate, daemon=True)
    thread.start()
    closer = threading.Thread(target=closing.close, daemon=True)
    try:
        assert entered.wait(5), "migration never reached the channel switch"
        closer.start()
        wait_until(lambda: closing.closed)
        release.set()
        thread.join(5)
        closer.join(5)
        assert not thread.is_alive() and not closer.is_alive()
        if incoming:
            wait_until(lambda: incoming[0].fileno() == -1, timeout=1)
        assert closing.closed and closing.state is SessionState.CLOSED
    finally:
        release.set()
        thread.join(5)
        if closer.ident is not None:
            closer.join(5)
        for sock in incoming:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def test_unanswered_migration_times_out_without_a_second_wait(pair):
    a, b = pair
    old_endpoint, old_keys = b.endpoint, b.keys
    b.migrator.attempt_s = 0.15
    started = time.monotonic()
    assert not b.migrator.migrate("test timeout")
    assert time.monotonic() - started < 0.8
    assert b.state is SessionState.ESTABLISHED and b.epoch == 0
    assert b.endpoint == old_endpoint and b.keys == old_keys
    ra, rb = Receiver(a), Receiver(b)
    a.send(b"old channel still works")
    b.send(b"reply after timeout")
    wait_until(lambda: rb.texts() == [b"old channel still works"]
               and ra.texts() == [b"reply after timeout"])


@pytest.mark.parametrize("failure", ["drop_resume", "bad_resume", "drop_ok", "bad_ok",
                                     "partial_ok", "close_new", "close_after_ok", "drop_ready",
                                     "connect_failure"])
def test_failed_handoff_keeps_both_original_channels(pair, monkeypatch, failure):
    import client.mtd.migration as migration

    a, b = pair
    a.migrator.attempt_s = b.migrator.attempt_s = 0.25
    originals = [(s.channel, s.endpoint, s.keys) for s in pair]
    send = RecordChannel.send
    decision = migration._send_decision
    connect = socket.create_connection

    def fail_send(channel, msg_type, payload):
        if msg_type is MsgType.RESUME and failure in ("drop_resume", "bad_resume"):
            if failure == "drop_resume":
                return
            payload = b"wrong resume proof"
        if msg_type is MsgType.RESUME_OK:
            if failure == "drop_ok":
                return
            if failure == "bad_ok":
                payload = b"wrong confirmation proof"
            if failure == "partial_ok":
                from common.records import seal

                record = seal(*channel._send_keys, msg_type, channel.epoch,
                              channel.send_seq, payload)
                channel.send_seq += 1
                channel.sock.sendall(record[:25])
                return
            if failure == "close_new":
                channel.sock.shutdown(socket.SHUT_RDWR)
                channel.sock.close()
                raise OSError("replacement connection failed")
            if failure == "close_after_ok":
                send(channel, msg_type, payload)
                channel.sock.shutdown(socket.SHUT_RDWR)
                channel.sock.close()
                return
        return send(channel, msg_type, payload)

    def fail_decision(channel, epoch, nonce, value, deadline):
        if failure == "drop_ready" and value == b"ready":
            return
        return decision(channel, epoch, nonce, value, deadline)

    def fail_connect(endpoint, *args, **kwargs):
        if failure == "connect_failure":
            raise ConnectionRefusedError("replacement unavailable")
        return connect(endpoint, *args, **kwargs)

    monkeypatch.setattr(RecordChannel, "send", fail_send)
    monkeypatch.setattr(migration, "_send_decision", fail_decision)
    monkeypatch.setattr(socket, "create_connection", fail_connect)
    ra, rb = Receiver(a), Receiver(b)
    started = time.monotonic()
    assert not b.migrator.migrate("failed handoff")
    assert time.monotonic() - started < 0.75
    wait_until(lambda: all(s.state is SessionState.ESTABLISHED for s in pair), timeout=1)
    for session, (channel, endpoint, keys) in zip(pair, originals):
        assert session.channel is channel and session.endpoint == endpoint
        assert session.keys == keys and session.epoch == 0
    a.send(b"original channel survived")
    b.send(b"reply after failed handoff")
    wait_until(lambda: rb.texts() == [b"original channel survived"]
               and ra.texts() == [b"reply after failed handoff"])
    assert ra.error is rb.error is None
    monkeypatch.setattr(RecordChannel, "send", send)
    monkeypatch.setattr(migration, "_send_decision", decision)
    monkeypatch.setattr(socket, "create_connection", connect)
    assert b.migrator.migrate("retry")
    wait_until(lambda: a.epoch == b.epoch == 1)
    a.send(b"retry succeeded")
    wait_until(lambda: rb.texts()[-1:] == [b"retry succeeded"])


def test_handoff_deadline_cancels_a_confirmation_in_progress(pair, monkeypatch):
    a, b = pair
    a.migrator.attempt_s = b.migrator.attempt_s = 0.2
    entered, release = threading.Event(), threading.Event()
    send = RecordChannel.send
    results = []

    def pause_confirmation(channel, msg_type, payload):
        if msg_type is MsgType.RESUME_OK:
            entered.set()
            assert release.wait(2)
        return send(channel, msg_type, payload)

    monkeypatch.setattr(RecordChannel, "send", pause_confirmation)
    ra, rb = Receiver(a), Receiver(b)
    worker = threading.Thread(target=lambda: results.append(b.migrator.migrate()), daemon=True)
    worker.start()
    try:
        assert entered.wait(1)
        worker.join(0.6)
        assert not worker.is_alive() and results == [False]
    finally:
        release.set()
        worker.join(2)
    wait_until(lambda: a.state is b.state is SessionState.ESTABLISHED)
    assert a.epoch == b.epoch == 0
    a.send(b"no late switch")
    b.send(b"original reply")
    wait_until(lambda: rb.texts() == [b"no late switch"] and ra.texts() == [b"original reply"])
    assert ra.error is rb.error is None


@pytest.mark.parametrize("cut", [10, 25])
def test_handoff_timeout_preserves_a_partial_original_record(pair, cut):
    from client.mtd.migration import _recv_decision
    from common.encoding import pack_fields
    from common.records import seal

    a, b = pair
    nonce = b"n" * 16
    payload = pack_fields((1).to_bytes(4, "big"), nonce, b"ready")
    record = seal(*a.channel._send_keys, MsgType.MIG_ACK, 0, 0, payload)
    a.sock.sendall(record[:cut])
    with pytest.raises(MigrationError, match="deadline"):
        _recv_decision(b.channel, 1, nonce, time.monotonic() + 0.05)
    assert b.channel.recv_seq == 0
    a.sock.sendall(record[cut:])
    assert b.channel.recv() == (MsgType.MIG_ACK, payload)
    a.channel.send_seq = 1
    a.send(b"message after partial control")
    assert b.recv() == (MsgType.DATA, b"message after partial control")


def test_handoff_wait_does_not_consume_resumed_chat_data(pair):
    from client.mtd.migration import _recv_decision

    a, b = pair
    a.send(b"peer already resumed the original connection")
    with pytest.raises(MigrationError, match="decision was not received"):
        _recv_decision(b.channel, 1, b"n" * 16, time.monotonic() + 0.1)
    assert b.recv() == (MsgType.DATA, b"peer already resumed the original connection")


def test_migration_is_not_abandoned_after_the_channel_has_switched(pair, monkeypatch):
    a, b = pair
    Receiver(a), Receiver(b)
    b.migrator.attempt_s = 0.15
    switched, release = threading.Event(), threading.Event()
    original = b.switch_to
    result = []

    def pause_after_switch(*args):
        original(*args)
        switched.set()
        assert release.wait(5)

    monkeypatch.setattr(b, "switch_to", pause_after_switch)
    worker = threading.Thread(target=lambda: result.append(b.migrator.migrate("test")),
                              daemon=True)
    worker.start()
    try:
        assert switched.wait(5)
        worker.join(0.5)
        release.set()
        worker.join(5)
        assert result == [True]
        assert a.epoch == b.epoch == 1
    finally:
        release.set()
        worker.join(5)


@pytest.fixture
def resume_attempt(pair):
    a, b = pair
    listener = socket.create_server(free_endpoint())
    pending = _Pending(1, listener.getsockname(), b"a" * 16, time.monotonic() + 5)
    pending.n_2 = b"b" * 16
    pending.keys = next_keys(b.keys, b.sid, 1, pending.n_1, pending.n_2)
    pending.keys_ready.set()
    guard = EndpointGuard(listener, b, pending)
    sockets = []

    def connect():
        sender, receiver = socket.socketpair()
        sockets.extend((sender, receiver))
        channel = a._new_channel(sender, 1, pending.keys)
        channel.send(MsgType.RESUME, resume_proof(
            pending.keys, b"resume", b.sid, 1, pending.n_1, pending.n_2))
        return receiver

    yield pending, guard, connect
    guard.close()
    for sock in sockets:
        sock.close()


def test_valid_resume_for_abandoned_migration_is_rejected(resume_attempt):
    pending, guard, connect = resume_attempt
    pending.status = "failed"
    with pytest.raises(MigrationError, match="no longer pending"):
        guard._try_resume(connect())
    assert pending.arrived.empty()


def test_duplicate_valid_resume_cannot_claim_migration_twice(resume_attempt):
    pending, guard, connect = resume_attempt
    assert guard._try_resume(connect())
    with pytest.raises(MigrationError, match="no longer pending"):
        guard._try_resume(connect())
    assert pending.arrived.qsize() == 1


def test_mig_req_outside_the_pool_is_rejected(pair):
    a, b = pair
    with pytest.raises(MigrationError, match="outside the pool"):
        a.migrator.handle_mig_req(encode_mig_req(1, free_endpoint(), b"n" * 16))


def test_mig_req_for_a_wrong_epoch_is_rejected(pair, peer_config):
    a, b = pair
    entry = peer_config["mtd"]["endpoint_pool"][2]
    with pytest.raises(MigrationError, match="epoch"):
        a.migrator.handle_mig_req(encode_mig_req(5, (entry["host"], entry["port"]), b"n" * 16))


def test_unsolicited_connections_are_rejected_and_counted(pair):
    a, b = pair
    for _ in range(3):
        with socket.create_connection(b.endpoint) as sock:
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n" + bytes(40))
    wait_until(lambda: b.monitor._window["failed_checks"] >= 3)
    assert b.monitor._window["new_connections"] >= 3
    assert b.state is SessionState.ESTABLISHED
    a.send(b"junk connections do not end the chat")
    b.send(b"still connected")
    assert b.recv() == (MsgType.DATA, b"junk connections do not end the chat")
    assert a.recv() == (MsgType.DATA, b"still connected")


@pytest.mark.parametrize("risk_level", ["high", "elevated"])
def test_flood_triggers_a_migration(peer_config, private_keys, risk_level):
    peer_config["mtd"]["migration_interval_s"] = 3600 if risk_level == "high" else 4
    if risk_level == "elevated":
        peer_config["risk"]["t_high"] = 1.0
    peer_config["risk"]["window_s"] = 0.5
    a, b = run_pair(peer_config, private_keys)
    try:
        Receiver(a)
        rb = Receiver(b)
        status = []
        b.notify = status.append
        old = b.endpoint
        held = []
        deadline = time.monotonic() + 15
        while b.epoch == 0 and time.monotonic() < deadline:
            try:
                held.append(socket.create_connection(old, timeout=0.5))
            except OSError:
                break
            time.sleep(0.01)
        assert b.epoch >= 1 and a.epoch == b.epoch
        assert b.endpoint != old
        wait_until(lambda: any(f"moved ({risk_level} risk)" in line for line in status))
        a.send(b"still here")
        wait_until(lambda: rb.texts() == [b"still here"])
    finally:
        for sock in held:
            sock.close()
        a.close()
        b.close()


def test_monitor_scores_normal_and_abnormal_windows(peer_config):
    monitor = RiskMonitor(peer_config)
    for _ in range(20):
        monitor.record("message_rate", 2)
        assert monitor.end_window() < peer_config["risk"]["t_mid"]
    assert not monitor.should_migrate()
    for _ in range(2):
        monitor.record("new_connections", 60)
        monitor.record("failed_checks", 40)
        monitor.record("unfinished_handshakes", 16)
        monitor.record("accept_queue_fill", 1.0)
        assert monitor.end_window() > peer_config["risk"]["t_high"]
    assert monitor.should_migrate()


def test_monitor_one_stray_connection_is_not_an_attack(peer_config):
    monitor = RiskMonitor(peer_config)
    monitor.record("new_connections", 1)
    monitor.record("failed_checks", 1)
    assert monitor.end_window() < peer_config["risk"]["t_mid"]


def test_monitor_rejects_unknown_features(peer_config):
    with pytest.raises(ValueError):
        RiskMonitor(peer_config).record("cpu", 1)


def test_rate_limits(pair, peer_config):
    _, b = pair
    b.migrator.cooldown_s = 60
    Receiver(pair[0]), Receiver(b)
    assert b.migrator.migrate("first")
    assert not b.migrator.allowed_now()
    assert not b.migrator.migrate("second")


def test_pool_pick(private_keys):
    endpoints = [("127.0.0.1", port) for port in range(9001, 9007)]
    pool = EndpointPool(endpoints)
    key = private_keys["alice"]
    picks = [pool.pick(exclude=endpoints[0], random_bytes=lambda n: prng.whitened_bytes(n, key))
             for _ in range(600)]
    assert endpoints[0] not in picks
    assert set(picks) == set(endpoints[1:])
    assert all(60 < picks.count(e) < 180 for e in endpoints[1:])
    with pytest.raises(ValueError):
        EndpointPool([endpoints[0]]).pick(exclude=endpoints[0])


def test_migration_send_leaves_the_shared_socket_timeout_alone():
    # a reader on the same socket must never inherit a migration deadline
    ours, theirs = socket.socketpair()
    key = bytes(32)
    channel = RecordChannel(ours, send_keys=(key, key), recv_keys=(key, key))
    send, seen = channel.send, []

    def watch(msg_type, payload):
        seen.append(ours.gettimeout())
        send(msg_type, payload)

    channel.send = watch
    try:
        _send_until(channel, MsgType.MIG_REQ, b"move", time.monotonic() + 5)
        assert seen == [None] and ours.gettimeout() is None
    finally:
        ours.close()
        theirs.close()
