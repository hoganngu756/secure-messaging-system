# Secure Messaging System

A secure chat application with Moving-Target Defense. A central server handles
login and chat setup, then two clients talk directly over an encrypted,
authenticated connection that can move to a new endpoint during the session.

It uses RSA signatures, Diffie-Hellman and HMAC-SHA-256.

> **Work in progress:** the networking and most of the cryptography are not
> implemented yet.

## Setup

Requires Python 3.12.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Generate keys for `server`, `alice` and `bob` as described in
[keys/README.md](keys/README.md).

## Run

Run each command from the repo root in its own terminal.

```sh
python -m server.server
python -m client.cli --user alice --key keys/alice.pem
python -m client.cli --user bob --key keys/bob.pem
```

## Test

```sh
pytest
```
