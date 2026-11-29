<!-- Owner: shared -->
# secure-messaging-system

A two-person Python project: secure chat with Moving-Target Defense (MTD) by
endpoint migration.

**Status: scaffold.** Only `kdf()` and `load_config()` are implemented. Every
other function raises `NotImplementedError`.

## Overview

- A central server handles login, availability and chat setup.
- Two clients then talk to each other directly.
- Both channels share one record format: type, epoch, seq, length, ciphertext,
  tag. Encrypt-then-MAC, with keystream block `i = HMAC(enc_key, epoch, seq, i)`.
- Allowed primitives: RSA signatures, Diffie-Hellman, HMAC-SHA-256 and a PRNG.
- Clients move a live session to a new endpoint periodically, or when the risk
  score stays high.

See [API.md](API.md) for signatures and the wire format, and
[CONTRIBUTING.md](CONTRIBUTING.md) for the git workflow.

## Layout

```
common/      constants, config, encoding, records, kdf, prng, handshake
server/      state table, login, threaded TCP server
client/      CLI, server connection, peer session
client/mtd/  endpoint pool, migration, risk monitor
attacker/    demonstration attacks (local use only)
keys/        RSA keys (private keys are never committed)
tests/       pytest suite
config.json  all tunables
```

## Ownership

| Owner | Files |
|---|---|
| Person A (server side) | `common/records.py`, `common/encoding.py`, `server/*`, `client/cli.py`, `client/server_conn.py`, `config.json`, `tests/test_records.py` |
| Person B (peer side + MTD) | `common/kdf.py`, `common/prng.py`, `common/handshake.py`, `client/peer_session.py`, `client/mtd/*`, `tests/test_kdf.py`, `tests/test_handshake.py` |
| Split: `attacker/attack.py` | A: `replay-login`, `wrong-key`. B: `tamper`, `replay-record`, `flood` |
| Shared | everything else |

## Setup

Requires Python 3.12.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

Generate keys for `server`, `alice` and `bob` as described in
[keys/README.md](keys/README.md).

## Run

From the repo root, each command in its own terminal. These work once the stubs
are implemented.

```sh
python -m server.server
python -m client.cli --user alice --key keys/alice.pem
python -m client.cli --user bob --key keys/bob.pem
```

Attacks, against your own local deployment only:

```sh
python -m attacker.attack replay-login  --target 127.0.0.1:9000
python -m attacker.attack wrong-key     --target 127.0.0.1:9000
python -m attacker.attack tamper        --target 127.0.0.1:9001
python -m attacker.attack replay-record --target 127.0.0.1:9001
python -m attacker.attack flood         --target 127.0.0.1:9001
```
