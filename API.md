<!-- Owner: shared -->
# API

The interface contract between Person A and Person B. Change it in the same PR as
the code.

`Endpoint` means `tuple[str, int]`. `RSAPrivateKey` and `RSAPublicKey` come from
`cryptography`.

## Wire format

All integers are unsigned and big-endian.

### Field encoding

`pack_fields(f1, f2, ...)` = `len(f1) (4) || f1 || len(f2) (4) || f2 || ...`

Inside fields: strings are UTF-8; epochs are 4 bytes; ports are 2 bytes.

### Record (both channels)

| Field | Bytes | Notes |
|---|---|---|
| type | 1 | `MsgType` |
| epoch | 4 | 0 until the first migration |
| seq | 8 | per direction |
| length | 4 | ciphertext length, at most 65536 |
| ciphertext | length | plaintext XOR keystream |
| tag | 32 | `HMAC(mac_key, type‖epoch‖seq‖length‖ciphertext)` |

Keystream block `i` (from 0) = `HMAC(enc_key, epoch (4) ‖ seq (8) ‖ i (4))`.

The receiver verifies the tag before decrypting and accepts only the expected
epoch and seq. Records are self-delimiting: read 17 header bytes, check
`length`, then read `length + 32` bytes.

### Handshake messages (before keys exist)

Sent as `frame length (4) || pack_fields(...)`.

Login:

| # | Direction | Contents |
|---|---|---|
| 1 | U → S | uid, N_c, X |
| 2 | S → U | N_s (one-time, 10 s expiry), Y |
| 3 | U → S | Sig_U(uid, N_c, N_s, X, Y) |
| 4 | S → U | key-confirmation MAC |

Peer handshake message layout: **to be defined** (Person B).

### Record payloads (proposed)

| Type | Value | Direction | Payload |
|---|---|---|---|
| LIST | 1 | U → S; S → U | request: empty; reply: `pack_fields(uid, ...)` |
| CHAT_REQ | 2 | U → S | `pack_fields(target)` |
| INCOMING | 3 | S → U | `pack_fields(requester)` |
| ACCEPT | 4 | U → S | `pack_fields(requester, host, port)` |
| DECLINE | 5 | U → S; S → U | `pack_fields(other_uid)` |
| APPROVED | 6 | S → both | `pack_fields(sid, peer_id, host, port)` |
| END | 7 | U → S | `pack_fields(sid)` |
| DATA | 32 | peer | message bytes |
| CLOSE | 33 | peer | empty |
| MIG_REQ | 34 | peer | `pack_fields(new_epoch, host, port, nonce)` |
| MIG_ACK | 35 | peer | `pack_fields(new_epoch, nonce)` |
| RESUME | 36 | peer, on new endpoint | `pack_fields(sid, new_epoch, proof)` |
| RESUME_OK | 37 | peer, on new endpoint | `pack_fields(new_epoch, proof)` |

### Open decisions

- DH modulus: `config.json` gives only `p_bits` and `g`. Suggested: the RFC 3526
  2048-bit MODP group (group 14), added to `common/constants.py`.
- Server authentication: the login flow has no server signature, so the key
  confirmation does not prove to the client who it is talking to.
- `sid` argument to `derive_session_keys` on the server channel (there is no SID
  at login).
- KDF labels, and how per-epoch direction keys are derived from `K(e+1)`.
- How a client obtains and trusts a peer's public key.
- How records and RESUME on a new endpoint are matched to keys.

## common/constants.py

```python
Endpoint = tuple[str, int]
HEADER_FORMAT = ">BIQI"; HEADER_LEN = 17; TAG_LEN = 32
KEY_LEN = 32; NONCE_LEN = 16; SID_LEN = 16; MAX_PAYLOAD_LEN = 65536

class MsgType(IntEnum): ...      # values in the payload table above
class ServerState(Enum): OFFLINE, IDLE, PENDING, BUSY
class SessionState(Enum): HANDSHAKE, ESTABLISHED, MIGRATING, CLOSED
```

## common/config.py

```python
load_config(path: str | Path | None = None) -> dict[str, Any]
```

## common/encoding.py (A)

```python
class EncodingError(ValueError)
pack_fields(*fields: bytes) -> bytes
unpack_fields(data: bytes) -> list[bytes]
```

## common/records.py (A)

```python
class RecordError(Exception)
keystream(enc_key: bytes, epoch: int, seq: int, length: int) -> bytes
seal(enc_key: bytes, mac_key: bytes, msg_type: MsgType, epoch: int, seq: int,
     plaintext: bytes) -> bytes
open_record(enc_key: bytes, mac_key: bytes, record: bytes, expected_epoch: int,
            expected_seq: int) -> tuple[MsgType, bytes]
```

## common/kdf.py (B)

```python
kdf(secret: bytes, salt: bytes, label: bytes) -> bytes   # HMAC(HMAC(salt, secret), label)

@dataclass(frozen=True)
class SessionKeys:
    enc_a2b: bytes; mac_a2b: bytes; enc_b2a: bytes; mac_b2a: bytes; migration: bytes

derive_session_keys(shared: bytes, sid: bytes, n_a: bytes, n_b: bytes) -> SessionKeys
```

## common/prng.py (B)

```python
whitened_bytes(n: int, host_key: RSAPrivateKey) -> bytes
new_nonce(host_key: RSAPrivateKey) -> bytes              # 128-bit
new_sid(host_key: RSAPrivateKey) -> bytes                # 128-bit
new_dh_exponent(p: int, host_key: RSAPrivateKey) -> int
```

## common/handshake.py (B)

```python
class HandshakeError(Exception)
dh_public(g: int, p: int, exponent: int) -> int
check_dh_value(y: int, p: int) -> None                   # requires 1 < y < p-1
sign(private_key: RSAPrivateKey, *fields: bytes) -> bytes
verify(public_key: RSAPublicKey, signature: bytes, *fields: bytes) -> None
key_confirmation(mac_key: bytes, transcript: bytes) -> bytes
```

## server/state.py (A)

```python
class StateTable:
    __init__(host_key: RSAPrivateKey, chat_request_timeout_s: float = 30.0)
    lock: threading.Lock
    set_online(uid: str, online: bool = True) -> None
    list_idle(exclude: str | None = None) -> list[str]
    request_chat(requester: str, target: str) -> bool
    accept(requester: str, target: str) -> bytes | None    # SID
    decline_or_expire(requester: str, target: str) -> None
    end_session(sid: bytes, uid: str) -> None
```

## server/login.py (A)

```python
handle_login(conn: socket.socket, state_table: StateTable,
             config: dict) -> tuple[str, SessionKeys]
```

## server/server.py (A)

```python
handle_client(conn: socket.socket, addr: Endpoint, state_table: StateTable,
              config: dict) -> None
run_server(config: dict) -> None
main() -> None
```

## client/cli.py (A)

```python
COMMANDS = ("list", "chat", "accept", "decline", "send", "close", "quit")
build_parser() -> argparse.ArgumentParser                # --user, --key
main(argv: list[str] | None = None) -> None
```

## client/server_conn.py (A)

```python
@dataclass(frozen=True)
class ChatApproval: sid: bytes; peer_id: str; endpoint: Endpoint

class ServerConnection:
    __init__(config: dict, uid: str, private_key: RSAPrivateKey)
    login() -> None
    list_idle() -> list[str]
    request_chat(target: str) -> ChatApproval | None
    accept(requester: str, endpoint: Endpoint) -> ChatApproval | None
    decline(requester: str) -> None
    report_end(sid: bytes) -> None
```

## client/peer_session.py (B)

```python
class PeerSession:
    __init__(config: dict, my_id: str, peer_id: str, sid: bytes,
             private_key: RSAPrivateKey)
    state: SessionState                                   # starts as HANDSHAKE
    connect_as_initiator(endpoint: Endpoint) -> None
    accept_as_responder(listener: socket.socket) -> None
    send(plaintext: bytes, msg_type: MsgType = MsgType.DATA) -> None
    recv() -> tuple[MsgType, bytes]
    close() -> None
```

## client/mtd/pool.py (B)

```python
class EndpointPool:
    __init__(endpoints: Sequence[Endpoint])
    pick(exclude: Endpoint | None = None) -> Endpoint     # uniform random
```

## client/mtd/migration.py (B)

```python
class Migrator:
    __init__(session: PeerSession, pool: EndpointPool, config: dict)
    migrate() -> bool
    handle_mig_req(payload: bytes) -> None
    allowed_now() -> bool
```

## client/mtd/monitor.py (B)

```python
FEATURES = ("new_connections", "unfinished_handshakes", "failed_checks",
            "accept_queue_fill", "message_rate")

class RiskMonitor:
    __init__(config: dict)
    record(feature: str, value: float) -> None
    end_window() -> float                                 # R in 0..1
    should_migrate() -> bool
```

## attacker/attack.py (split)

```python
replay_login(target: str) -> None      # A
wrong_key(target: str) -> None         # A
tamper(target: str) -> None            # B
replay_record(target: str) -> None     # B
flood(target: str) -> None             # B
build_parser() -> argparse.ArgumentParser
main(argv: list[str] | None = None) -> None
```
