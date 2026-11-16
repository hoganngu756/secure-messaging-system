"""Protected record layer: type, epoch, seq, length, ciphertext, tag (encrypt-then-MAC)."""
import struct
from .crypto import mac

HDR = struct.Struct(">BIQI")  # type, epoch, seq, length
TAG_LEN = 32

# Server channel
LIST, CHAT_REQ, INCOMING, ACCEPT, DECLINE, APPROVED, END = range(1, 8)
# Peer channel
DATA, CLOSE, MIG_REQ, MIG_ACK, RESUME, RESUME_OK = range(10, 16)


class RecordError(Exception):
    pass


def keystream(enc_key: bytes, epoch: int, seq: int, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += mac(enc_key, struct.pack(">IQI", epoch, seq, i))
        i += 1
    return out[:n]


class Direction:
    """Keys + counter for one direction. Use separate instances for send and recv."""

    def __init__(self, enc_key: bytes, mac_key: bytes, epoch: int = 0):
        self.enc_key, self.mac_key, self.epoch, self.seq = enc_key, mac_key, epoch, 0

    def seal(self, rtype: int, plaintext: bytes) -> bytes:
        self.seq += 1
        ks = keystream(self.enc_key, self.epoch, self.seq, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, ks))
        hdr = HDR.pack(rtype, self.epoch, self.seq, len(ct))
        return hdr + ct + mac(self.mac_key, hdr, ct)

    def open(self, record: bytes) -> tuple[int, bytes]:
        if len(record) < HDR.size + TAG_LEN:
            raise RecordError("short")
        hdr, rest = record[:HDR.size], record[HDR.size:]
        rtype, epoch, seq, length = HDR.unpack(hdr)
        ct, tag = rest[:-TAG_LEN], rest[-TAG_LEN:]
        if len(ct) != length:
            raise RecordError("length")
        import hmac as _h
        if not _h.compare_digest(tag, mac(self.mac_key, hdr, ct)):
            raise RecordError("bad mac")
        if epoch != self.epoch or seq != self.seq + 1:
            raise RecordError("replay/reorder")
        self.seq = seq
        ks = keystream(self.enc_key, epoch, seq, len(ct))
        return rtype, bytes(a ^ b for a, b in zip(ct, ks))

    def ratchet(self, new_epoch: int, nonces: bytes) -> None:
        """K(e+1) = HMAC(K(e), epoch, both nonces). Sequence numbers continue."""
        e = struct.pack(">I", new_epoch)
        self.enc_key = mac(self.enc_key, e, nonces)
        self.mac_key = mac(self.mac_key, e, nonces)
        self.epoch = new_epoch
