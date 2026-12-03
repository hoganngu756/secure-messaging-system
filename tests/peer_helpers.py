"""Helpers for tests that run real peer sessions."""

import copy
import itertools
import socket
import threading

from client.peer_session import PeerSession

_counter = itertools.count(1)


def new_sid() -> bytes:
    return next(_counter).to_bytes(4, "big") + b"test-sid-000"


def free_endpoint() -> tuple[str, int]:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[:2]


def free_pool(count: int = 6) -> list[dict]:
    return [{"host": host, "port": port} for host, port in (free_endpoint() for _ in range(count))]


def run_pair(config, private_keys, sid=None, a_id="alice", b_id="bob"):
    """Run a handshake between two real sessions; return (initiator, responder).

    The responder listens on the first endpoint of the configured pool. Raises
    the responder's error if its side fails.
    """
    sid = sid or new_sid()
    entry = config["mtd"]["endpoint_pool"][0]
    endpoint = (entry["host"], entry["port"])
    listener = socket.create_server(endpoint)
    b = PeerSession(copy.deepcopy(config), b_id, a_id, sid, private_keys[b_id])
    errors = []

    def respond():
        try:
            b.accept_as_responder(listener)
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    a = PeerSession(copy.deepcopy(config), a_id, b_id, sid, private_keys[a_id])
    try:
        a.connect_as_initiator(endpoint)
    finally:
        thread.join(15)
        listener.close()
    if errors:
        a.close()
        raise errors[0]
    return a, b
