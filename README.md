# Secure Messaging System

Server-coordinated, client-to-client secure chat with Moving-Target Defense (see design report).

```
config.py        all tunables
common/          encoding, crypto primitives, record layer, handshakes
server/          listener, per-client threads, locked state table
client/          CLI, peer session state machine
mtd/             endpoint pool, migration, risk monitor
attacker/        demo-only replay/tamper/flood
keys/            <uid>.pub / <uid>.priv (privs gitignored)
tests/
```

Run: `python -m server.server`, `python -m client.cli alice`, tests: `python -m unittest discover`.
