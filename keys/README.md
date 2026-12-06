# keys/

The server and every user need an RSA key pair in this folder. No keys are
included in the repository, so create them before running the server or clients.
`pytest` makes its own temporary keys and does not need these.

Each key pair is two files, named by user ID (the server's ID is `server`):

| File | What it is | Who uses it |
|---|---|---|
| `<uid>.pem` | Private key. Keep it secret. | Only its owner, to sign during login and chat setup |
| `<uid>.pub.pem` | Public key. Safe to share. | Everyone else, to check that owner's signatures |

For example, the server checks a login by alice with `alice.pub.pem`, and bob
checks alice's chat handshake with the same file.

## Create the demo keys

Run this once from the repository root (requires OpenSSL). It creates both files
for `server`, `alice` and `bob`, which is everything the main README needs:

```sh
for uid in server alice bob; do
  if [ ! -e "keys/$uid.pem" ]; then
    (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "keys/$uid.pem")
  fi
  openssl pkey -in "keys/$uid.pem" -pubout -out "keys/$uid.pub.pem"
done
```

Running it again keeps existing private keys. To show two chats at once, add
`carol dave` to the list.

## Create one key pair

To add a single user (here `alice`):

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/alice.pem
openssl pkey -in keys/alice.pem -pubout -out keys/alice.pub.pem
chmod 600 keys/alice.pem
```

## Separate machines

Each host keeps only its own private key. The server needs every user's public
key; each client needs its chat partner's public key.
