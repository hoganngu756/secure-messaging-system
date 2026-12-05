import socket
import threading

import pytest
from cryptography.hazmat.primitives import serialization

import attacker.attack as attack
from attacker.attack import DEFENDED, INVALID, COMMANDS, RecordingProxy, build_parser, main
from client.server_conn import ServerConnection
from common import handshake, prng
from common.constants import DH_P, NONCE_LEN, ServerState
from common.framing import recv_exactly

pytestmark = pytest.mark.usefixtures("missing_helpers")

OFFLINE = ServerState.OFFLINE
ATTACKS = ["replay-login", "wrong-key"]


def write_key(path, key):
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)


@pytest.fixture
def alice_key(tmp_path, private_keys):
    return write_key(tmp_path / "alice.pem", private_keys["alice"])


@pytest.fixture(autouse=True)
def attack_config(server_config, monkeypatch):
    monkeypatch.setattr(attack, "load_config", lambda: server_config)
    return server_config


@pytest.fixture
def target(server):
    return f"127.0.0.1:{server.address[1]}"


@pytest.fixture
def run(capsys, alice_key):
    """Return a function running main() and giving (status, stdout, stderr)."""

    def run_attack(command, target, *extra):
        arguments = [command, "--target", target, *extra]
        if command == "replay-login" and "--key" not in extra:
            arguments += ["--key", alice_key]
        capsys.readouterr()
        with pytest.raises(SystemExit) as caught:
            main(arguments)
        out, err = capsys.readouterr()
        return caught.value.code, out, err

    return run_attack


def assert_result(result, status, prefix):
    code, out, err = result
    assert (code, err) == (status, ""), (code, out, err)
    assert out.startswith(prefix) and out.count("\n") == 1


def assert_invalid(result, text):
    code, out, err = result
    assert (code, out) == (2, ""), (code, out, err)
    assert text in err and err.count("\n") == 1 and "Traceback" not in err


def assert_login_works(config, private_keys, uid="alice"):
    connection = ServerConnection(config, uid, private_keys[uid])
    connection.login()
    try:
        connection.list_idle()
    finally:
        connection.close()


# Against the real server


@pytest.mark.parametrize("command", ATTACKS)
def test_server_rejects_the_attack(
    run, target, table, server_config, private_keys, command
):
    assert_result(run(command, target), 0, "REJECTED")
    assert table.state_of("alice") is OFFLINE
    assert_login_works(server_config, private_keys)


@pytest.mark.parametrize("command", ATTACKS)
def test_attack_on_another_user(run, target, tmp_path, private_keys, command):
    extra = ["--user", "bob"]
    if command == "replay-login":
        extra += ["--key", write_key(tmp_path / "bob.pem", private_keys["bob"])]
    assert_result(run(command, target, *extra), 0, "REJECTED")


def test_default_key_is_in_the_keys_directory(
    server, target, capsys, attack_config, keys_dir, private_keys, tmp_path
):
    for path in keys_dir.glob("*.pub.pem"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    write_key(tmp_path / "alice.pem", private_keys["alice"])
    attack_config["keys_dir"] = str(tmp_path)
    with pytest.raises(SystemExit) as caught:
        main(["replay-login", "--target", target])
    assert caught.value.code == 0
    assert capsys.readouterr().out.startswith("REJECTED")


def test_replay_succeeds_against_broken_randomness(
    run, target, table, monkeypatch, wait_until
):
    monkeypatch.setattr(prng, "new_nonce", lambda key: bytes(NONCE_LEN))
    monkeypatch.setattr(prng, "new_dh_exponent", lambda p, key: DH_P // 3)
    assert_result(run("replay-login", target), 1, "ATTACK SUCCEEDED")
    wait_until(lambda: table.state_of("alice") is OFFLINE)


def test_wrong_key_succeeds_against_a_server_that_skips_verification(
    run, target, table, monkeypatch, wait_until
):
    monkeypatch.setattr(handshake, "verify", lambda *args: None)
    assert_result(run("wrong-key", target), 1, "ATTACK SUCCEEDED")
    wait_until(lambda: table.state_of("alice") is OFFLINE)


# Results that cannot be judged


@pytest.mark.parametrize("command", ATTACKS)
def test_unregistered_user_is_not_reported_as_rejected(run, target, command):
    assert_invalid(run(command, target, "--user", "nobody"), "nobody")


def test_replay_needs_a_working_legitimate_login(
    run, target, server_config, private_keys, tmp_path
):
    wrong = write_key(tmp_path / "wrong.pem", private_keys["mallory"])
    assert_invalid(run("replay-login", target, "--key", wrong), "legitimate login failed")
    online = ServerConnection(server_config, "alice", private_keys["alice"])
    online.login()
    try:
        assert_invalid(run("replay-login", target), "already online")
        online.list_idle()  # the existing session is unaffected
    finally:
        online.close()


def test_client_side_failure_is_not_reported_as_rejected(run, target, monkeypatch):
    def broken(*args):
        raise RuntimeError("cannot sign")

    monkeypatch.setattr(handshake, "sign", broken)
    assert_invalid(run("wrong-key", target), "did not complete")


@pytest.mark.parametrize("command", ATTACKS)
@pytest.mark.parametrize("behaviour", ["silent", "closes at once"])
def test_broken_server_is_not_reported_as_rejected(
    run, attack_config, command, behaviour
):
    attack_config["timeouts"]["login_nonce_s"] = 0.3
    accepted = []
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                accepted.append(conn)
                if behaviour == "closes at once":
                    conn.close()

        threading.Thread(target=serve, daemon=True).start()
        result = run(command, f"127.0.0.1:{listener.getsockname()[1]}")
    for conn in accepted:
        conn.close()
    assert result[0] == 2 and result[1] == ""
    assert result[2].startswith("error: ") and result[2].count("\n") == 1


# Invalid input


@pytest.mark.parametrize("command", ATTACKS)
@pytest.mark.parametrize(
    "bad",
    ["", "localhost", "9000", ":9000", "host:", "host:0", "host:65536", "host:abc",
     "host:-1", "a:b:9000", "ho st:9000", "host:9000 "],
)
def test_malformed_target(run, command, bad):
    assert_invalid(run(command, bad), "expected host:port")


@pytest.mark.parametrize("command", ATTACKS)
def test_unreachable_target(run, command):
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    assert_invalid(run(command, f"127.0.0.1:{port}"), "cannot reach")


@pytest.mark.parametrize("command", ATTACKS)
def test_invalid_user(run, target, command):
    assert_invalid(run(command, target, "--user", "../x"), "invalid user ID")


def test_missing_key_file(run, target, tmp_path):
    missing = str(tmp_path / "missing.pem")
    assert_invalid(run("replay-login", target, "--key", missing), "cannot load private key")


# Parser and the other commands


def test_parser_lists_every_command():
    assert list(COMMANDS) == [
        "replay-login", "wrong-key", "tamper", "replay-record", "fabricate", "sniff",
        "flood", "mtd-demo",
    ]
    help_text = build_parser().format_help()
    assert all(name in help_text for name in COMMANDS)


@pytest.mark.parametrize(
    "command, flags",
    [
        ("replay-login", {"target", "user", "key_path"}),
        ("wrong-key", {"target", "user"}),
        ("flood", {"target"}),
        ("tamper", set()),
        ("replay-record", set()),
        ("fabricate", set()),
        ("sniff", set()),
        ("mtd-demo", set()),
    ],
)
def test_options_per_command(command, flags):
    arguments = [command, "--target", "127.0.0.1:9000"] if "target" in flags else [command]
    options = vars(build_parser().parse_args(arguments))
    assert set(options) == {"command", "func"} | flags
    if "user" in flags:
        assert options["user"] == "alice"


@pytest.fixture
def demo_keys(monkeypatch, private_keys, config):
    import copy

    from attacker import peer_attacks

    monkeypatch.setattr(peer_attacks, "_load_keys", lambda _config: {
        "alice": private_keys["alice"], "bob": private_keys["bob"]})
    monkeypatch.setattr(peer_attacks, "load_config", lambda: copy.deepcopy(config))


@pytest.mark.parametrize("command", ["tamper", "replay-record", "fabricate", "sniff"])
def test_peer_attacks_are_rejected(command, demo_keys, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main([command])
    assert exit_info.value.code == DEFENDED, capsys.readouterr().out
    assert "REJECTED" in capsys.readouterr().out


def test_flood_without_a_listener_is_invalid(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["flood", "--target", f"127.0.0.1:{_closed_port()}"])
    assert exit_info.value.code == INVALID


def _closed_port():
    import socket

    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


# Recording proxy


class Echo:
    """A server that sends back what it receives."""

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = self.listener.getsockname()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            while data := conn.recv(4096):
                conn.sendall(data)


@pytest.fixture
def echo():
    server = Echo()
    yield server
    server.listener.close()


def exchange(sock, data):
    sock.sendall(data)
    assert recv_exactly(sock, len(data)) == data


def test_proxy_records_only_the_first_client(echo):
    with RecordingProxy(echo.address) as proxy:
        with socket.create_connection(proxy.address, timeout=10) as first:
            exchange(first, b"first ")
            with socket.create_connection(proxy.address, timeout=10) as second:
                exchange(second, b"second")
            exchange(first, bytes(range(256)) * 200)
            first.shutdown(socket.SHUT_WR)
            assert first.recv(1) == b""
        assert proxy.wait_first_closed(10)
        assert proxy.recorded() == b"first " + bytes(range(256)) * 200


def test_proxy_closes_everything(echo):
    with RecordingProxy(echo.address) as proxy:
        client = socket.create_connection(proxy.address, timeout=10)
        exchange(client, b"hello")
        assert not proxy.wait_first_closed(0.05)
    with client:
        assert client.recv(1) == b""
    assert not any(thread.is_alive() for thread in [proxy._acceptor, *proxy._threads])
    with pytest.raises(OSError):
        socket.create_connection(proxy.address, timeout=2).close()


def test_proxy_with_an_unreachable_target():
    with socket.create_server(("127.0.0.1", 0)) as unused:
        address = unused.getsockname()
    with RecordingProxy(address) as proxy:
        with socket.create_connection(proxy.address, timeout=10) as client:
            assert client.recv(1) == b""
        assert proxy.recorded() == b""


def test_login_works_through_the_proxy(server, server_config, private_keys):
    with RecordingProxy(server.address) as proxy:
        config = {**server_config, "server": {"host": proxy.address[0], "port": proxy.address[1]}}
        connection = ServerConnection(config, "alice", private_keys["alice"])
        connection.login()
        captured = proxy.recorded()
        assert connection.list_idle() == []
        connection.close()
        assert proxy.wait_first_closed(10)
        hello, proof = attack._frames(captured)
        assert b"alice" in hello and len(proof) > 256
        assert proxy.recorded().startswith(captured) and len(proxy.recorded()) > len(captured)
