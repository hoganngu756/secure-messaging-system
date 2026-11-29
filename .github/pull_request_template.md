<!-- Owner: shared -->
## What changed

<!-- What and why, in a few sentences. -->

## Area

- [ ] common
- [ ] server
- [ ] client
- [ ] client/mtd
- [ ] attacker
- [ ] tests
- [ ] docs / CI / config

## Checklist

- [ ] `pytest` passes
- [ ] Rebased on `main`
- [ ] `API.md` updated (if a signature, wire format or `config.json` changed)
- [ ] No private keys committed

## Crypto review (reviewer)

Tick each item, or write "n/a".

- [ ] MAC is verified before decryption or any parsing of the payload
- [ ] Tags and proofs are compared with `hmac.compare_digest`
- [ ] No (key, epoch, seq) is ever used twice
- [ ] Each direction and purpose uses its own key
- [ ] Received DH values are range-checked before use
- [ ] Signatures and MACs cover all fields, encoded with `pack_fields`
- [ ] Randomness comes from `common/prng.py`
- [ ] Failures close the session or reject the message, and logs contain no secrets
