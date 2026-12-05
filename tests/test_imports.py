import importlib

import pytest

from common.config import load_config

MODULES = [
    "common",
    "common.constants",
    "common.config",
    "common.encoding",
    "common.framing",
    "common.keys",
    "common.messages",
    "common.records",
    "common.kdf",
    "common.prng",
    "common.handshake",
    "server",
    "server.state",
    "server.login",
    "server.server",
    "client",
    "client.cli",
    "client.server_conn",
    "client.peer_session",
    "client.mtd",
    "client.mtd.pool",
    "client.mtd.migration",
    "client.mtd.monitor",
    "attacker",
    "attacker.attack",
]


@pytest.mark.parametrize("name", MODULES)
def test_import(name):
    importlib.import_module(name)


def test_config_loads_and_risk_weights_sum_to_one():
    config = load_config()
    assert sum(config["risk"]["weights"].values()) == pytest.approx(1.0)
