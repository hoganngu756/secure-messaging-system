"""Real peer sessions: messaging, tampering, replay, migration and risk response."""

import socket
import threading
import time

import pytest

from client.mtd.migration import MigrationError, encode_mig_req
from client.mtd.monitor import RiskMonitor
from client.mtd.pool import EndpointPool
from common import prng
from common.constants import MsgType, SessionState
from common.records import RecordError
from tests.peer_helpers import free_endpoint, run_pair


class Receiver:
    """Runs recv() on a thread and collects what arrives."""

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
        except Exception as error:  # noqa: BLE001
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
    """Capture what bob's socket receives; the message text must not appear in it."""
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
    # Flip one ciphertext bit of a sealed record on its way to bob.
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
    real.sendall(sent[0])  # the attacker sends the same record again
    with pytest.raises(RecordError, match="unexpected seq"):
        b.recv()


def test_fabricated_record_is_rejected(pair):
    _, b = pair
    a_sock = pair[0].channel.sock
    a_sock.sendall(bytes(17 + 5 + 32))  # a record with an all-zero tag
    with pytest.raises(RecordError):
        b.recv()


def test_migration_keeps_the_session_and_closes_the_old_endpoint(pair):
    a, b = pair
    ra, rb = Receiver(a), Receiver(b)
    old = b.endpoint
    a.send(b"before")
    wait_until(lambda: rb.texts() == [b"before"])
    assert b.migrator.migrate("test")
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

    def chatter():
        i = 0
        while not stop.is_set():
            a.send(f"a{i}".encode())
            b.send(f"b{i}".encode())
            i += 1
            time.sleep(0.01)

    thread = threading.Thread(target=chatter, daemon=True)
    thread.start()
    for _ in range(4):
        assert b.migrator.migrate("test")
    stop.set()
    thread.join(10)
    time.sleep(0.5)
    sent_a = len(rb.texts())
    assert rb.texts() == [f"a{i}".encode() for i in range(sent_a)]
    assert ra.texts() == [f"b{i}".encode() for i in range(len(ra.texts()))]
    assert a.epoch == b.epoch == 4
    assert rb.error is None and ra.error is None


def test_epoch_keys_change_on_migration(pair):
    a, b = pair
    Receiver(a), Receiver(b)
    before = b.keys
    assert b.migrator.migrate("test")
    assert b.keys != before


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
    _, b = pair
    for _ in range(3):
        with socket.create_connection(b.endpoint) as sock:
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n" + bytes(40))
    wait_until(lambda: b.monitor._window["failed_checks"] >= 3)
    assert b.monitor._window["new_connections"] >= 3
    assert b.state is SessionState.ESTABLISHED


def test_flood_triggers_a_migration(peer_config, private_keys):
    peer_config["mtd"]["migration_interval_s"] = 3600
    peer_config["risk"]["window_s"] = 0.5
    a, b = run_pair(peer_config, private_keys)
    try:
        Receiver(a), Receiver(b)
        old = b.endpoint
        held = []
        deadline = time.monotonic() + 15
        while b.epoch == 0 and time.monotonic() < deadline:
            try:
                held.append(socket.create_connection(old, timeout=0.5))
            except OSError:
                break  # the endpoint has closed
            time.sleep(0.01)
        assert b.epoch >= 1 and a.epoch == b.epoch
        assert b.endpoint != old
        a.send(b"still here")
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
