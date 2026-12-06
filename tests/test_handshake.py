
import socket
import threading
import time

import pytest

from client.peer_session import PeerSession
from common import handshake, kdf, prng
from common.constants import DH_G, DH_P, SessionState
from common.encoding import pack_fields, unpack_fields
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
        handshake.verify(key.public_key(), signature, b"ab")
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
    sid = new_sid()
    endpoint = free_endpoint()
    listener = socket.create_server(endpoint)
    bob = PeerSession(peer_config, "bob", "alice", sid, private_keys["bob"])
    result = []
    thread = threading.Thread(
        target=lambda: _catch(result, bob.accept_as_responder, listener), daemon=True
    )
    thread.start()
    fields = (sid, b"alice", b"bob", b"n" * 16, (5).to_bytes(256, "big"))
    signature = handshake.sign(private_keys["alice"], b"peer-KE1", *fields)
    copied = pack_fields(b"KE1", *fields, signature)
    with socket.create_connection(endpoint) as sock:
        send_frame(sock, copied)
        recv_frame(sock, 4096)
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


def test_peer_handshake_signs_the_first_message(peer_config, private_keys, monkeypatch):
    import client.peer_session as peer_module

    frames = []
    original = peer_module.send_frame

    def capture(sock, payload):
        frames.append(payload)
        original(sock, payload)

    monkeypatch.setattr(peer_module, "send_frame", capture)
    alice, bob = run_pair(peer_config, private_keys)
    try:
        first = unpack_fields(frames[0])
        assert first[:4] == [b"KE1", alice.sid, b"alice", b"bob"]
        assert len(first) == 7
        handshake.verify(private_keys["alice"].public_key(), first[-1],
                         b"peer-KE1", *first[1:-1])
        second = unpack_fields(frames[1])
        assert second[:2] == [b"KE2", alice.sid]
        assert len(second) == 5
        assert len(unpack_fields(frames[2])) == 2
        assert alice.keys == bob.keys
    finally:
        alice.close()
        bob.close()


@pytest.mark.parametrize("attempt", ["unsigned", "forged", "modified"])
def test_bad_first_signature_is_rejected_before_dh(peer_config, private_keys, monkeypatch,
                                                  attempt):
    fields = [new_sid(), b"alice", b"bob", b"n" * 16, (5).to_bytes(256, "big")]
    signature = handshake.sign(private_keys["alice"], b"peer-KE1", *fields)
    if attempt == "forged":
        signature = handshake.sign(private_keys["mallory"], b"peer-KE1", *fields)
    elif attempt == "modified":
        fields[3] = b"m" * 16
    payload = pack_fields(b"KE1", *fields, *([] if attempt == "unsigned" else [signature]))
    bob = PeerSession(peer_config, "bob", "alice", fields[0], private_keys["bob"])

    def unexpected_dh(*args):
        pytest.fail("generated a DH response before authenticating the initiator")

    monkeypatch.setattr(prng, "new_dh_exponent", unexpected_dh)
    sender, receiver = socket.socketpair()
    try:
        send_frame(sender, payload)
        with pytest.raises(HandshakeError):
            bob._run_responder(receiver, private_keys["alice"].public_key(),
                               time.monotonic() + 1)
    finally:
        sender.close()
        receiver.close()


def test_initiator_rejects_changed_sid_in_second_message(peer_config, private_keys,
                                                        monkeypatch):
    import client.peer_session as peer_module

    original = peer_module.send_frame

    def alter_sid(sock, payload):
        fields = unpack_fields(payload)
        if fields[0] == b"KE2":
            fields[1] = b"wrong-session-id"
            payload = pack_fields(*fields)
        original(sock, payload)

    monkeypatch.setattr(peer_module, "send_frame", alter_sid)
    peer_config["timeouts"]["handshake_window_s"] = 1
    with pytest.raises(HandshakeError):
        run_pair(peer_config, private_keys)


def _catch(errors, func, *args):
    try:
        func(*args)
    except Exception as error:
        errors.append(error)
