import hashlib
import hmac
import secrets
import socket
import threading
import time
import types

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from common import handshake, kdf, prng
from common.config import load_config
from common.constants import DH_G, DH_P, NONCE_LEN, SID_LEN
from common.encoding import pack_fields
from common.handshake import HandshakeError
from server.server import run_server
from server.state import StateTable

USERS = ("alice", "bob", "carol", "dave")


# Reference versions of the helpers in common/


def _pss(salt_length):
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length)


def _check_dh_value(y, p):
    if not 1 < y < p - 1:
        raise HandshakeError("DH value out of range")


def _sign(private_key, *fields):
    return private_key.sign(
        pack_fields(*fields), _pss(padding.PSS.DIGEST_LENGTH), hashes.SHA256()
    )


def _verify(public_key, signature, *fields):
    try:
        public_key.verify(
            signature, pack_fields(*fields), _pss(padding.PSS.AUTO), hashes.SHA256()
        )
    except InvalidSignature:
        raise HandshakeError("bad signature") from None


def _derive_session_keys(shared, sid, n_a, n_b):
    salt = hashlib.sha256(pack_fields(sid, n_a, n_b)).digest()
    labels = (b"enc a2b", b"mac a2b", b"enc b2a", b"mac b2a", b"migration")
    return kdf.SessionKeys(*(kdf.kdf(shared, salt, label) for label in labels))


@pytest.fixture(scope="session")
def reference_helpers():
    return types.SimpleNamespace(
        sign=_sign, verify=_verify, derive_session_keys=_derive_session_keys
    )


@pytest.fixture(scope="session")
def private_keys():
    names = (*USERS, "server", "mallory")
    return {name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in names}


@pytest.fixture
def missing_helpers(monkeypatch, private_keys):
    # Temporary until the real helper lands: each is replaced only if it is unimplemented.
    key = private_keys["mallory"]
    public = key.public_key()
    helpers = [
        (prng, "whitened_bytes", lambda n, k: secrets.token_bytes(n), (16, key)),
        (prng, "new_nonce", lambda k: secrets.token_bytes(NONCE_LEN), (key,)),
        (prng, "new_sid", lambda k: secrets.token_bytes(SID_LEN), (key,)),
        (prng, "new_dh_exponent", lambda p, k: 2 + secrets.randbelow(p - 3), (DH_P, key)),
        (handshake, "dh_public", lambda g, p, e: pow(g, e, p), (DH_G, DH_P, 5)),
        (handshake, "check_dh_value", _check_dh_value, (2, DH_P)),
        (handshake, "sign", _sign, (key, b"probe")),
        (handshake, "verify", _verify, (public, b"probe", b"probe")),
        (handshake, "key_confirmation",
         lambda k, t: hmac.new(k, t, hashlib.sha256).digest(), (bytes(32), b"probe")),
        (kdf, "derive_session_keys", _derive_session_keys, (b"s", b"", b"a", b"b")),
    ]
    for module, name, reference, arguments in helpers:
        try:
            getattr(module, name)(*arguments)
        except NotImplementedError:
            monkeypatch.setattr(module, name, reference)
        except HandshakeError:
            pass  # implemented, and rejected the probe values


@pytest.fixture(scope="session")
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


# A real server


@pytest.fixture(scope="session")
def wait_until():
    """Return a function that polls until a condition holds."""

    def wait(condition, timeout=10.0):
        deadline = time.monotonic() + timeout
        while not condition():
            assert time.monotonic() < deadline, "condition not reached"
            time.sleep(0.01)

    return wait


class RunningServer:
    """run_server in a thread, listening on a free port."""

    def __init__(self, config, table=None, listener=None):
        sock = socket.create_server(("127.0.0.1", 0)) if listener is None else listener
        self.address = sock.getsockname()
        config["server"] = {"host": self.address[0], "port": self.address[1]}
        self.config = config
        self.table = table
        self.stop = threading.Event()
        self.thread = threading.Thread(
            target=run_server,
            args=(config,),
            kwargs={"listener": sock, "stop": self.stop, "state_table": table},
            daemon=True,
        )
        self.thread.start()

    def shut_down(self):
        self.stop.set()
        self.thread.join(timeout=10)
        assert not self.thread.is_alive(), "server did not stop"


@pytest.fixture
def server_config(config):
    config["timeouts"]["chat_request_s"] = 3
    config["timeouts"]["expiry_sweep_s"] = 0.05
    return config


@pytest.fixture
def table(private_keys, server_config):
    return StateTable(
        private_keys["server"],
        chat_request_timeout_s=server_config["timeouts"]["chat_request_s"],
    )


@pytest.fixture
def start(server_config, table):
    """Return a function starting a server; all are stopped after the test."""
    servers = []

    def start_server(**kwargs):
        kwargs.setdefault("table", table)
        servers.append(RunningServer(server_config, **kwargs))
        return servers[-1]

    yield start_server
    for running in servers:
        running.shut_down()


@pytest.fixture
def server(start):
    return start()


# Real peer sessions


@pytest.fixture
def peer_config(config):
    """Config for real peer sessions: free ports and fast, frequent migration."""
    from tests.peer_helpers import free_pool

    config["mtd"]["endpoint_pool"] = free_pool()
    config["mtd"]["migration_interval_s"] = 3600  # tests migrate explicitly
    config["mtd"]["migration_jitter_s"] = 0
    config["mtd"]["cooldown_s"] = 0
    config["mtd"]["max_migrations_per_minute"] = 100
    return config
