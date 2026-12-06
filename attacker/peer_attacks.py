import copy
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

from client.peer_session import PeerSession
from common.config import DEFAULT_CONFIG_PATH, load_config
from common.constants import HEADER_FORMAT, HEADER_LEN, TAG_LEN, Endpoint, MsgType
from common.framing import recv_exactly
from common.keys import KeyLoadError, load_private_key


class DemoError(Exception):
    """attack setup failure"""


def _demo_sid() -> bytes:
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


class RecordProxy:
    """relay and capture attack traffic"""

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
        except Exception:
            pass


def _session_through_proxy(on_record: Callable[[bytes], list[bytes]]):
    config = load_config()
    config["mtd"]["enabled"] = False
    keys = _load_keys(config)
    sid = _demo_sid()
    endpoint = _free_endpoint()
    listener = socket.create_server(endpoint)
    bob = PeerSession(copy.deepcopy(config), "bob", "alice", sid, keys["bob"])
    errors: list[Exception] = []

    def respond() -> None:
        try:
            bob.accept_as_responder(listener)
        except Exception as error:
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
    result: list[tuple[str, str]] = []

    def run() -> None:
        try:
            msg_type, payload = bob.recv()
            result.append(("ok", f"{msg_type.name} {payload!r}"))
        except Exception as error:
            result.append(("rejected", f"{type(error).__name__}: {error}"))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    return result[0] if result else ("timeout", "nothing arrived")


def tamper() -> bool:
    # test rejection of a modified record
    def flip(record: bytes) -> list[bytes]:
        i = HEADER_LEN + 3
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


def replay_record() -> bool:
    # test rejection of a replayed record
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


def fabricate() -> bool:
    # test rejection of a forged record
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


def sniff() -> bool:
    # check captured traffic for plaintext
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
        except Exception:
            pass
    proxy.close()


def flood(target: str, duration: float = 20.0, rate: float = 100.0) -> bool:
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
