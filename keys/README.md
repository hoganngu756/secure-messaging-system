<!-- Owner: shared -->
# keys/

| File | Contents | In git? |
|---|---|---|
| `<uid>.pem` | RSA private key | **No** (ignored) |
| `<uid>.pub.pem` | RSA public key | Yes |

The server's key pair uses the uid `server`.

Generate a pair:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/alice.pem
openssl pkey -in keys/alice.pem -pubout -out keys/alice.pub.pem
chmod 600 keys/alice.pem
```

Never commit a private key. If one is pushed, treat it as compromised: generate
a new pair and replace the public key. Deleting the file in a later commit does
not remove it from history.
