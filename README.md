# Secure Messaging System

A secure chat application with Moving-Target Defense. A central server handles
login and chat setup, then two clients talk directly over an encrypted,
authenticated connection that can move to a new endpoint during the session.

It uses RSA signatures, Diffie-Hellman and HMAC-SHA-256.

## Setup

Requires Python 3.12.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Keys

The server and each user need an RSA key pair in `keys/`. None are included, so
create them first with the one command in [key setup](keys/README.md), which
also explains what each key file is for. Tests do not need them.

## Run

Run each command from the repo root in its own terminal. In each new terminal,
run `source .venv/bin/activate` first. Addresses and timeouts are set in
`config.json`.

```sh
python -m server.server
python -m client.cli --user alice --key keys/alice.pem
python -m client.cli --user bob --key keys/bob.pem
```

To show two chats at once, create `carol` and `dave` keys as well (see
[key setup](keys/README.md)) and start their clients the same way.

Client commands:

| Command | Action |
|---|---|
| `list` | Show idle users |
| `chat <user>` | Request a chat |
| `accept <user>` | Accept a request |
| `decline <user>` | Decline a request |
| `send <text>` | Send a message |
| `close` | End the current chat |
| `quit` | Log out and exit |

Example: in alice's terminal run `list`, then `chat bob`; in bob's terminal run
`accept alice`; then either side can `send hello`. `close` ends the chat.

## Attack demos

Each attack command prints `REJECTED` (exit status 0) or `ATTACK SUCCEEDED` (1).
Exit status 2 means the attack could not be carried out. Run them in this order.

1. Login attacks: start only the server, before any client logs in. The attacker
   pretends to be alice, so alice must not be logged in.

   ```sh
   python -m attacker.attack wrong-key --target 127.0.0.1:9000
   python -m attacker.attack replay-login --target 127.0.0.1:9000
   ```

2. Peer attacks: these need no server or clients. Each creates its own local
   alice-bob chat using the keys above.

   ```sh
   python -m attacker.attack sniff
   python -m attacker.attack tamper
   python -m attacker.attack replay-record
   python -m attacker.attack fabricate
   ```

3. Flood: start the clients and a chat as in [Run](#run). The user who accepted
   the chat (bob in the example) prints its current endpoint, for example
   `[mtd] chat endpoint 127.0.0.1:9004 (epoch 0)`. Use that endpoint as the
   target:

   ```sh
   python -m attacker.attack flood --target 127.0.0.1:9004
   ```

   Use the endpoint from bob's latest `[mtd]` line, because it changes after
   every move. Continue sending messages to show that the same chat survives the
   move. The old listener closes.

Normal chats also move on the configured schedule (60 seconds plus or minus 10
seconds by default); the successor is sent inside an encrypted, authenticated
migration record.

## Test

Run the automated tests with pytest:

```sh
pytest
```
