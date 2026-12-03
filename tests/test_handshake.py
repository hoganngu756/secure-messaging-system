"""Handshake helpers and the client-to-client signed DH handshake."""

import socket
import threading

import pytest

from client.peer_session import PeerSession
from common import handshake, kdf, prng
from common.constants import DH_G, DH_P, SessionState
from common.encoding import pack_fields
from common.framing import recv_frame, send_frame
from common.handshake import HandshakeError
from tests.peer_helpers import free_endpoint, new_sid, run_pair


@pytest.mark.parametrize("case", ["zero", "one", "p_minus_1"])
def test_dh_range_check_rejects(case):
    """check_dh_value rejects 0, 1 and p - 1."""
    value = {"zero": 0, "one": 1, "p_minus_1": DH_P - 1}[case]
    with pytest.raises(HandshakeError):
        handshake.check_dh_value(value, DH_P)


def test_dh_range_check_accepts_a_real_value(private_keys):
    exponent = prng.new_dh_exponent(DH_P, private_keys["alice"])
    handshake.check_dh_value(handshake.dh_public(DH_G, DH_P, exponent), DH_P)


def test_sign_and_verify(private_keys, reference_helpers):
    key = private_keys["alice"]
    signature = handshake.sign(key, b"a", b"b")
    handshake.verify(key.public_key(), signature, b"a", b"b")
    reference_helpers.verify(key.public_key(), signature, b"a", b"b")
    with pytest.raises(HandshakeError):
        handshake.verify(key.public_key(), signature, b"ab")  # field boundaries matter
    with pytest.raises(HandshakeError):
        handshake.verify(private_keys["bob"].public_key(), signature, b"a", b"b")


def test_derive_session_keys_matches_the_agreed_definition(reference_helpers):
    args = (b"shared", b"S" * 16, b"n" * 16, b"m" * 16)
    keys = kdf.derive_session_keys(*args)
    assert keys == reference_helpers.derive_session_keys(*args)
    assert len({keys.enc_a2b, keys.mac_a2b, keys.enc_b2a, keys.mac_b2a, keys.migration}) == 5
    assert kdf.derive_session_keys(b"shared", b"T" * 16, b"n" * 16, b"m" * 16) != keys


def test_prng_values(private_keys):
    key = private_keys["alice"]
    nonces = {prng.new_nonce(key) for _ in range(200)}
    assert len(nonces) == 200 and all(len(n) == 16 for n in nonces)
    assert len(prng.new_sid(key)) == 16
    assert len(prng.whitened_bytes(100, key)) == 100
    assert all(1 < prng.new_dh_exponent(DH_P, key) < DH_P - 1 for _ in range(20))


def test_handshake_establishes_matching_keys(peer_config, private_keys):
    a, b = run_pair(peer_config, private_keys)
    try:
        assert a.state is b.state is SessionState.ESTABLISHED
        assert a.keys == b.keys
    finally:
        a.close()
        b.close()


def test_each_session_gets_fresh_keys(peer_config, private_keys):
    """Two sessions between the same users get independent keys (fresh DH and nonces)."""
    first = run_pair(peer_config, private_keys)
    for session in first:
        session.close()
    second = run_pair(peer_config, private_keys)
    try:
        assert first[0].keys != second[0].keys
    finally:
        for session in second:
            session.close()


def test_impersonator_is_rejected(peer_config, private_keys):
    """mallory claims to be alice but can only sign with her own key."""
    sid = new_sid()
    endpoint = free_endpoint()
    listener = socket.create_server(endpoint)
    bob = PeerSession(peer_config, "bob", "alice", sid, private_keys["bob"])
    peer_config["timeouts"]["handshake_window_s"] = 2
    errors = []
    thread = threading.Thread(
        target=lambda: _catch(errors, bob.accept_as_responder, listener), daemon=True
    )
    thread.start()
    fake = PeerSession(peer_config, "alice", "bob", sid, private_keys["mallory"])
    with pytest.raises(HandshakeError):
        fake.connect_as_initiator(endpoint)
    thread.join(10)
    listener.close()
    assert errors and isinstance(errors[0], HandshakeError)
    assert bob.state is SessionState.CLOSED


def test_initiator_rejects_a_fake_responder(peer_config, private_keys):
    """mallory answers at bob's endpoint; alice must notice the signature is not bob's."""
    sid = new_sid()
    endpoint = free_endpoint()
    listener = socket.create_server(endpoint)
    fake_bob = PeerSession(peer_config, "bob", "alice", sid, private_keys["mallory"])
    thread = threading.Thread(
        target=lambda: _catch([], fake_bob.accept_as_responder, listener), daemon=True
    )
    peer_config["timeouts"]["handshake_window_s"] = 2
    thread.start()
    alice = PeerSession(peer_config, "alice", "bob", sid, private_keys["alice"])
    with pytest.raises(HandshakeError, match="bad signature"):
        alice.connect_as_initiator(endpoint)
    thread.join(10)
    listener.close()


def test_sid_not_burned_by_copied_first_message(peer_config, private_keys):
    """A replayed or copied KE1 fails, but alice can still connect afterwards."""
    sid = new_sid()
    endpoint = free_endpoint()
    listener = socket.create_server(endpoint)
    bob = PeerSession(peer_config, "bob", "alice", sid, private_keys["bob"])
    result = []
    thread = threading.Thread(
        target=lambda: _catch(result, bob.accept_as_responder, listener), daemon=True
    )
    thread.start()
    # An attacker who saw a KE1 for this SID sends a copy and cannot finish.
    copied = pack_fields(b"KE1", sid, b"alice", b"bob", b"n" * 16,
                         (5).to_bytes(256, "big"))
    with socket.create_connection(endpoint) as sock:
        send_frame(sock, copied)
        recv_frame(sock, 4096)  # bob's KE2; the attacker cannot sign KE3
    alice = PeerSession(peer_config, "alice", "bob", sid, private_keys["alice"])
    alice.connect_as_initiator(endpoint)
    thread.join(10)
    listener.close()
    try:
        assert not result, result
        assert bob.state is SessionState.ESTABLISHED
    finally:
        alice.close()
        bob.close()


def test_third_user_cannot_use_another_pairs_sid(peer_config, private_keys):
    """carol, with her own valid key, cannot join the session the server set up for alice."""
    sid = new_sid()
    endpoint = free_endpoint()
    listener = socket.create_server(endpoint)
    peer_config["timeouts"]["handshake_window_s"] = 2
    bob = PeerSession(peer_config, "bob", "alice", sid, private_keys["bob"])
    errors = []
    thread = threading.Thread(
        target=lambda: _catch(errors, bob.accept_as_responder, listener), daemon=True
    )
    thread.start()
    carol = PeerSession(peer_config, "carol", "bob", sid, private_keys["carol"])
    with pytest.raises(HandshakeError):
        carol.connect_as_initiator(endpoint)
    thread.join(10)
    listener.close()
    assert errors


def test_used_sid_cannot_be_used_again(peer_config, private_keys):
    sid = new_sid()
    a, b = run_pair(peer_config, private_keys, sid=sid)
    a.close()
    b.close()
    peer_config["timeouts"]["handshake_window_s"] = 2
    with pytest.raises(HandshakeError):
        run_pair(peer_config, private_keys, sid=sid)


def _catch(errors, func, *args):
    try:
        func(*args)
    except Exception as error:  # noqa: BLE001
        errors.append(error)
