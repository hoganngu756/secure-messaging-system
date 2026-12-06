# Secure Messaging System

A secure chat application with Moving-Target Defense. A central server handles
login and chat setup, then two clients talk directly over an encrypted,
authenticated connection that moves to a new endpoint during the session.

It uses RSA signatures, Diffie-Hellman and HMAC-SHA-256.

## Requirements

- Python 3.12
- `cryptography` 42 or later and `pytest` 8 or later (listed in `requirements.txt`)
- OpenSSL, to generate keys

## Installation

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run `source .venv/bin/activate` again in every new terminal.

## Keys

The server and every user need an RSA key pair in `keys/`. From the repo root,
create them for the server and three users:

```sh
for uid in server alice bob carol; do
  if [ ! -e "keys/$uid.pem" ]; then
    (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "keys/$uid.pem")
  fi
  openssl pkey -in "keys/$uid.pem" -pubout -out "keys/$uid.pub.pem"
done
```

Private keys (`*.pem`) are ignored by Git and must never be committed. See
[keys/README.md](keys/README.md) for details.

## Usage

Run each command from the repo root in its own terminal. Settings such as
addresses, timeouts and migration intervals are in `config.json`.

```sh
python -m server.server
python -m client.cli --user alice --key keys/alice.pem
python -m client.cli --user bob --key keys/bob.pem
python -m client.cli --user carol --key keys/carol.pem
```

| Command | Action |
|---|---|
| `list` | Show idle users |
| `chat <user>` | Request a chat |
| `accept <user>` | Accept a request |
| `decline <user>` | Decline a request |
| `send <text>` | Send a message |
| `close` | End the current chat |
| `quit` | Log out and exit |

## Demo

Use five terminals: server, alice, bob, carol and attacker. Each attack prints
`REJECTED` (exit status 0) or `ATTACK SUCCEEDED` (1); status 2 means it could
not be carried out.

1. **Start the server.**
   `python -m server.server`

2. **Login attacks** (attacker terminal, before any client logs in; alice must
   be logged out):
   ```sh
   python -m attacker.attack wrong-key --target 127.0.0.1:9000
   python -m attacker.attack replay-login --target 127.0.0.1:9000
   ```

3. **Log in** alice, bob and carol. The server logs each login.

4. **Discover and chat.** Carol runs `list` and sees alice and bob. Alice runs
   `chat bob` and bob runs `accept alice`. Carol's `list` now shows no one
   available. Alice and bob `send` messages to each other.

5. **Peer attacks** (attacker terminal; each builds its own local chat):
   ```sh
   python -m attacker.attack sniff
   python -m attacker.attack tamper
   python -m attacker.attack replay-record
   python -m attacker.attack fabricate
   ```

   | Property | Code | Attack |
   |---|---|---|
   | Authentication | [server/login.py](server/login.py), [client/peer_session.py](client/peer_session.py) | `wrong-key`, `replay-login`, `fabricate` |
   | Session establishment | [common/handshake.py](common/handshake.py), [common/kdf.py](common/kdf.py) | |
   | Confidentiality | `keystream` in [common/records.py](common/records.py) | `sniff` |
   | Integrity | tag check in [common/records.py](common/records.py) | `tamper` |
   | Freshness | epoch and sequence checks in [common/records.py](common/records.py) | `replay-record`, `replay-login` |

6. **Trigger a migration.** Bob (who accepted) prints
   `[mtd] chat endpoint 127.0.0.1:<port> (epoch 0)`. Flood that endpoint:
   ```sh
   python -m attacker.attack flood --target 127.0.0.1:<port>
   ```
   Within a few seconds bob prints `[mtd] moved (high risk) to ...` and alice
   prints `[mtd] bob moved the chat ... (epoch 1)`. Send another message to show
   the chat continues. The old endpoint no longer accepts connections:
   `nc -vz 127.0.0.1 <old port>` fails. Without an attack, chats also move on
   their own about every 60 seconds.

7. **End the session.** Alice runs `close`; both sides report the chat ended and
   carol's `list` shows alice and bob again. Run `quit` in each client.

## Tests

```sh
pytest
```

Tests create their own temporary keys.
