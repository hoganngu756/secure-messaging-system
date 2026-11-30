# Secure Messaging System

A secure chat application with Moving-Target Defense. A central server handles
login and chat setup, then two clients talk directly over an encrypted,
authenticated connection that can move to a new endpoint during the session.

It uses RSA signatures, Diffie-Hellman and HMAC-SHA-256.

> **Work in progress:** parts of the cryptography, the client-to-client session
> and endpoint migration are not implemented yet, so login and chat do not run
> end to end.

## Setup

Requires Python 3.12.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Keys

Generate a key pair for the server and for each user. Running this again
replaces the existing keys.

```sh
for uid in server alice bob; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/$uid.pem
  openssl pkey -in keys/$uid.pem -pubout -out keys/$uid.pub.pem
  chmod 600 keys/$uid.pem
done
```

Private keys (`<uid>.pem`) are ignored by Git and must never be committed. Public
keys (`<uid>.pub.pem`) can be committed.

## Run

Run each command from the repo root in its own terminal. Addresses and timeouts
are set in `config.json`.

```sh
python -m server.server
python -m client.cli --user alice --key keys/alice.pem
python -m client.cli --user bob --key keys/bob.pem
```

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

## Attack demos

Start the server first. `replay-login` also requires that `alice` is not logged
in.

```sh
python -m attacker.attack wrong-key --target 127.0.0.1:9000
python -m attacker.attack replay-login --target 127.0.0.1:9000
```

Each prints `REJECTED` (exit status 0) or `ATTACK SUCCEEDED` (1). Exit status 2
means the attack could not be carried out.

## Test

```sh
pytest
```
