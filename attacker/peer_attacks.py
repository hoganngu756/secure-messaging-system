"""Attacks on the client-to-client channel and on MTD, for our own local deployment.

tamper, replay-record and sniff run a real alice-bob session on this machine
(keys/alice.pem and keys/bob.pem) through a proxy the attacker controls, so the
attacker sits on the path of every byte. flood attacks a live client's chat
endpoint. mtd-demo runs the whole moving-target story in one process.
"""

import copy
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

from client.mtd.monitor import level
from client.peer_session import PeerSession
from common.config import DEFAULT_CONFIG_PATH, load_config
from common.constants import HEADER_FORMAT, HEADER_LEN, TAG_LEN, Endpoint, MsgType
from common.framing import recv_exactly
from common.keys import KeyLoadError, load_private_key

POLL_S = 0.1


class DemoError(Exception):
    """Raised when a demo cannot be set up."""


def _demo_sid() -> bytes:
    """A fresh 16-byte SID; a responder never accepts the same SID twice."""
    return b"demo" + time.time_ns().to_bytes(12, "big")


def _free_endpoint() -> Endpoint:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[:2]


def _load_keys(config: dict[str, Any]) -> dict[str, Any]:
    keys_dir = DEFAULT_CONFIG_PATH.parent / config["keys_dir"]
    try:
        return {uid: load_private_key(keys_dir / f"{uid}.pem") for uid in ("alice", "bob")}
    except KeyLoadError as error:
        raise DemoError(f"{error} (generate keys as described in the README)") from error


def demo_config(pool_size: int = 6) -> dict[str, Any]:
    """The repo config with a pool of free local ports, for in-process demos."""
    config = load_config()
    config["mtd"]["endpoint_pool"] = [
        {"host": host, "port": port} for host, port in (_free_endpoint() for _ in range(pool_size))
    ]
    return config


class RecordProxy:
    """Forwards one TCP connection, letting the attacker act on alice's records.

    alice's two handshake frames pass through untouched. After them, her
    traffic to bob is split into records, each passed to
    ``on_record(record) -> list[bytes]``, which returns what to forward instead.
    Everything seen is kept in ``captured``.
    """

    def __init__(self, target: Endpoint, on_record: Callable[[bytes], list[bytes]]) -> None:
        self.target = target
        self.on_record = on_record
        self.captured = bytearray()
        self.records: list[bytes] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.address: Endpoint = self._listener.getsockname()[:2]
        self._sockets: list[socket.socket] = []
        threading.Thread(target=self._run, daemon=True).start()

    def close(self) -> None:
        for sock in (self._listener, *self._sockets):
            try:
                sock.close()
            except OSError:
                pass

    def _run(self) -> None:
        try:
            client, _ = self._listener.accept()
            server = socket.create_connection(self.target)
        except OSError:
            return
        self._sockets += [client, server]
        threading.Thread(target=self._pipe, args=(server, client), daemon=True).start()
        self._alice_to_bob(client, server)

    def _pipe(self, source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                self.captured += data
                sink.sendall(data)
        except OSError:
            pass

    def _alice_to_bob(self, client: socket.socket, server: socket.socket) -> None:
        try:
            # alice sends exactly two handshake frames (KE1, KE3), then records.
            for _ in range(2):
                prefix = recv_exactly(client, 4)
                frame = prefix + recv_exactly(client, int.from_bytes(prefix, "big"))
                self.captured += frame
                server.sendall(frame)
            while True:
                header = recv_exactly(client, HEADER_LEN)
                length = struct.unpack(HEADER_FORMAT, header)[-1]
                record = header + recv_exactly(client, length + TAG_LEN)
                self.captured += record
                self.records.append(record)
                for out in self.on_record(record):
                    server.sendall(out)
        except Exception:  # noqa: BLE001 - either side closing ends the demo
            pass


def _session_through_proxy(on_record: Callable[[bytes], list[bytes]]):
    """Start alice and bob talking through a RecordProxy. Return (alice, bob, proxy)."""
    config = demo_config()
    config["mtd"]["enabled"] = False
    keys = _load_keys(config)
    sid = _demo_sid()
    entry = config["mtd"]["endpoint_pool"][0]
    endpoint = (entry["host"], entry["port"])
    listener = socket.create_server(endpoint)
    bob = PeerSession(copy.deepcopy(config), "bob", "alice", sid, keys["bob"])
    errors: list[Exception] = []

    def respond() -> None:
        try:
            bob.accept_as_responder(listener)
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    proxy = RecordProxy(endpoint, on_record)
    alice = PeerSession(copy.deepcopy(config), "alice", "bob", sid, keys["alice"])
    alice.connect_as_initiator(proxy.address)
    thread.join(10)
    listener.close()
    if errors:
        raise DemoError(f"bob's handshake failed: {errors[0]}")
    return alice, bob, proxy


def _bob_receives(bob: PeerSession, timeout: float = 5.0) -> tuple[str, str]:
    """Return ("ok", text) or ("rejected", reason) for bob's next record."""
    result: list[tuple[str, str]] = []

    def run() -> None:
        try:
            msg_type, payload = bob.recv()
            result.append(("ok", f"{msg_type.name} {payload!r}"))
        except Exception as error:  # noqa: BLE001
            result.append(("rejected", f"{type(error).__name__}: {error}"))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    return result[0] if result else ("timeout", "nothing arrived")


def tamper(target: str | None = None) -> bool:
    """Flip one bit of a chat record in transit; bob must reject it."""
    def flip(record: bytes) -> list[bytes]:
        i = HEADER_LEN + 3  # a ciphertext byte
        return [record[:i] + bytes([record[i] ^ 0x01]) + record[i + 1:]]

    alice, bob, proxy = _session_through_proxy(flip)
    try:
        print("alice sends: 'transfer $10 to carol'; the attacker flips one ciphertext bit")
        alice.send(b"transfer $10 to carol")
        outcome, detail = _bob_receives(bob)
        print(f"bob: {detail}")
        return outcome == "rejected" and "bad tag" in detail
    finally:
        _end(alice, bob, proxy)


def replay_record(target: str | None = None) -> bool:
    """Resend a captured chat record; bob must reject the old sequence number."""
    alice, bob, proxy = _session_through_proxy(lambda record: [record])
    try:
        alice.send(b"yes, I agree")
        outcome, detail = _bob_receives(bob)
        print(f"bob accepts the original: {detail}")
        print("the attacker sends the same record again")
        proxy._sockets[1].sendall(proxy.records[0])
        outcome, detail = _bob_receives(bob)
        print(f"bob: {detail}")
        return outcome == "rejected" and "seq" in detail
    finally:
        _end(alice, bob, proxy)


def fabricate(target: str | None = None) -> bool:
    """Inject a record the attacker made up; bob must reject its tag."""
    alice, bob, proxy = _session_through_proxy(lambda record: [record])
    try:
        body = b"this record was forged"
        forged = struct.pack(HEADER_FORMAT, MsgType.DATA, 0, 0, len(body)) + body + bytes(TAG_LEN)
        print("the attacker injects a DATA record with seq 0 and a made-up tag")
        proxy._sockets[1].sendall(forged)
        outcome, detail = _bob_receives(bob)
        print(f"bob: {detail}")
        return outcome == "rejected"
    finally:
        _end(alice, bob, proxy)


def sniff(target: str | None = None) -> bool:
    """Record everything on the wire; no message text may appear in it."""
    alice, bob, proxy = _session_through_proxy(lambda record: [record])
    secret = b"the exam answers are in the blue folder"
    try:
        alice.send(secret)
        outcome, detail = _bob_receives(bob)
        print(f"bob decrypts: {detail}")
        time.sleep(0.2)
        captured = bytes(proxy.captured)
        record = proxy.records[-1]
        print(f"the attacker captured {len(captured)} bytes; the chat record on the wire:")
        print(f"  {record.hex()}")
        found = secret in captured or secret[:8] in captured
        print("plaintext found in the capture" if found else "no plaintext in the capture")
        return outcome == "ok" and not found
    finally:
        _end(alice, bob, proxy)


def _end(alice: PeerSession, bob: PeerSession, proxy: RecordProxy) -> None:
    for session in (alice, bob):
        try:
            session.close()
        except Exception:  # noqa: BLE001
            pass
    proxy.close()


def flood(target: str, duration: float = 20.0, rate: float = 100.0) -> bool:
    """Flood a chat endpoint with connections and junk until it stops answering.

    Each connection is held open and sent garbage, as a resource-exhaustion
    attacker would. Returns True if the endpoint closed (the victim migrated)
    within ``duration`` seconds.
    """
    host, port = target
    held: list[socket.socket] = []
    sent = refused = 0
    start = time.monotonic()
    print(f"flooding {host}:{port} at about {rate:g} connections/s for up to {duration:g} s")
    try:
        while time.monotonic() - start < duration:
            try:
                sock = socket.create_connection((host, port), timeout=1)
                sock.sendall(b"\x20" + bytes(32))
                held.append(sock)
                sent += 1
                refused = 0
            except OSError:
                refused += 1
                if refused >= 5:
                    elapsed = time.monotonic() - start
                    print(f"after {sent} connections and {elapsed:.1f} s the endpoint "
                          f"refuses connections: the client moved away")
                    return True
            if len(held) > 200:
                held.pop(0).close()
            time.sleep(1 / rate)
        print(f"sent {sent} connections; the endpoint is still open")
        return False
    finally:
        for sock in held:
            sock.close()


def mtd_demo(target: str | None = None) -> bool:
    """Run normal chat, scheduled migration, a flood and the tracking check in one process."""
    config = demo_config()
    config["mtd"].update(migration_interval_s=4, migration_jitter_s=1, cooldown_s=2,
                         max_migrations_per_minute=20)
    config["risk"]["window_s"] = 0.5
    keys = _load_keys(config)
    sid = _demo_sid()
    entry = config["mtd"]["endpoint_pool"][0]
    first = (entry["host"], entry["port"])
    listener = socket.create_server(first)
    bob = PeerSession(copy.deepcopy(config), "bob", "alice", sid, keys["bob"])
    alice = PeerSession(copy.deepcopy(config), "alice", "bob", sid, keys["alice"])
    bob.notify = lambda m: print(f"  bob   | {m}")
    alice.notify = lambda m: print(f"  alice | {m}")
    thread = threading.Thread(target=bob.accept_as_responder, args=(listener,), daemon=True)
    thread.start()
    alice.connect_as_initiator(first)
    thread.join(10)
    listener.close()
    received: list[bytes] = []

    def receive(session: PeerSession) -> None:
        try:
            while True:
                msg_type, payload = session.recv()
                if msg_type is MsgType.CLOSE:
                    return
                received.append(payload)
        except Exception:  # noqa: BLE001
            pass

    for session in (alice, bob):
        threading.Thread(target=receive, args=(session,), daemon=True).start()
    ok = True
    try:
        print("\n1. Normal activity: chatting for 10 s; bob moves on its schedule")
        for i in range(20):
            alice.send(f"hi {i}".encode())
            bob.send(f"hello {i}".encode())
            time.sleep(0.5)
        normal = bob.migrator.migrations
        risk = bob.monitor.last_risk
        print(f"   {normal} scheduled migrations, risk {risk:.2f} "
              f"({level(risk, config)}), {len(received)} of 40 messages delivered")
        ok &= normal >= 1 and len(received) == 40

        print("\n2. Abnormal activity: an attacker floods bob's current endpoint")
        bob.migrator.scheduled = False  # from here on only risk can move bob
        time.sleep(bob.migrator.cooldown_s)
        target = bob.endpoint
        before = bob.migrator.migrations
        moved = flood(target, duration=15)
        ok &= moved and bob.migrator.migrations > before
        ok &= bob.migrator.last_reason == "high risk"
        print(f"   bob's move was triggered by: {bob.migrator.last_reason}")
        alice.send(b"still talking after the flood")
        time.sleep(0.5)
        ok &= received[-1] == b"still talking after the flood"
        print(f"   the chat continued at epoch {bob.epoch}: last message {received[-1]!r}")

        print("\n3. Tracking: the attacker knows the endpoint it flooded")
        try:
            socket.create_connection(target, timeout=1).close()
            print(f"   {target[0]}:{target[1]} still answers")
            ok = False
        except OSError:
            print(f"   {target[0]}:{target[1]} refuses connections")
        print(f"   the new endpoint {bob.endpoint[0]}:{bob.endpoint[1]} was sent only inside an "
              "encrypted MIG_REQ, and the first record there is under fresh epoch keys")
        print(f"   the attacker's best guess is 1 of {len(config['mtd']['endpoint_pool']) - 1} "
              "pool endpoints; scanning them raises the risk again")
    finally:
        alice.close()
        bob.close()
    return ok
