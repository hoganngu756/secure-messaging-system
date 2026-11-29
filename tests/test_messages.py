import random

import pytest

from common import messages
from common.constants import MAX_PAYLOAD_LEN, SID_LEN
from common.encoding import pack_fields
from common.messages import MAX_LIST_USERS, MessageError

SID = bytes(range(SID_LEN))
ENDPOINT = ("127.0.0.1", 9001)
HOST = b"127.0.0.1"
PORT = (9001).to_bytes(2, "big")

# (name, encoder arguments, decoded value)
ROUND_TRIPS = [
    ("list_request", (), None),
    ("list_reply", (["alice", "bob"],), ["alice", "bob"]),
    ("chat_req", ("bob",), "bob"),
    ("incoming", ("alice",), "alice"),
    ("accept", ("alice", ENDPOINT), ("alice", ENDPOINT)),
    ("decline_request", ("alice",), "alice"),
    ("decline_notice", ("bob",), "bob"),
    ("approved", (SID, "bob", ENDPOINT), (SID, "bob", ENDPOINT)),
    ("end", (SID,), SID),
]

# Decoders with a fixed number of fields, with a valid set of fields for each
FIXED = {
    "chat_req": [b"bob"],
    "incoming": [b"alice"],
    "accept": [b"alice", HOST, PORT],
    "decline_request": [b"alice"],
    "decline_notice": [b"bob"],
    "approved": [SID, b"bob", HOST, PORT],
    "end": [SID],
}

DECODERS = [name for name, _, _ in ROUND_TRIPS]


def encoder(name):
    return getattr(messages, f"encode_{name}")


def decoder(name):
    return getattr(messages, f"decode_{name}")


# Every uid argument of every encoder and field of every decoder
UID_ENCODERS = {
    "list_reply": lambda uid: messages.encode_list_reply(["alice", uid]),
    "chat_req": messages.encode_chat_req,
    "incoming": messages.encode_incoming,
    "accept": lambda uid: messages.encode_accept(uid, ENDPOINT),
    "decline_request": messages.encode_decline_request,
    "decline_notice": messages.encode_decline_notice,
    "approved": lambda uid: messages.encode_approved(SID, uid, ENDPOINT),
}

UID_PAYLOADS = {
    "list_reply": lambda uid: pack_fields(b"alice", uid),
    "chat_req": pack_fields,
    "incoming": pack_fields,
    "accept": lambda uid: pack_fields(uid, HOST, PORT),
    "decline_request": pack_fields,
    "decline_notice": pack_fields,
    "approved": lambda uid: pack_fields(SID, uid, HOST, PORT),
}

ENDPOINT_ENCODERS = {
    "accept": lambda endpoint: messages.encode_accept("alice", endpoint),
    "approved": lambda endpoint: messages.encode_approved(SID, "bob", endpoint),
}

ENDPOINT_PAYLOADS = {
    "accept": lambda host, port: pack_fields(b"alice", host, port),
    "approved": lambda host, port: pack_fields(SID, b"bob", host, port),
}


# Round trips and layout


@pytest.mark.parametrize("name, arguments, expected", ROUND_TRIPS, ids=DECODERS)
def test_round_trip(name, arguments, expected):
    assert decoder(name)(encoder(name)(*arguments)) == expected


@pytest.mark.parametrize("name", FIXED)
def test_wire_format(name):
    arguments = next(args for key, args, _ in ROUND_TRIPS if key == name)
    assert encoder(name)(*arguments) == pack_fields(*FIXED[name])


def test_list_request_is_empty():
    assert messages.encode_list_request() == b""


# Field counts and truncation


@pytest.mark.parametrize("name", FIXED)
@pytest.mark.parametrize("change", ["too_few", "too_many", "zero"])
def test_wrong_field_count_rejected(name, change):
    fields = FIXED[name]
    wrong = {"too_few": fields[:-1], "too_many": fields + [fields[-1]], "zero": []}[change]
    with pytest.raises(MessageError, match="fields"):
        decoder(name)(pack_fields(*wrong))


@pytest.mark.parametrize("payload", [pack_fields(b""), pack_fields(b"x"), b"x"])
def test_non_empty_list_request_rejected(payload):
    with pytest.raises(MessageError):
        messages.decode_list_request(payload)


@pytest.mark.parametrize("name, arguments, expected", ROUND_TRIPS, ids=DECODERS)
@pytest.mark.parametrize("tail", [b"\x00", b"\x00\x00\x00\x00", b"\x00\x00\x00\x01"])
def test_trailing_bytes_rejected(name, arguments, expected, tail):
    with pytest.raises(MessageError):
        decoder(name)(encoder(name)(*arguments) + tail)


@pytest.mark.parametrize("name", ["list_reply", *FIXED])
def test_truncated_payload_rejected(name):
    arguments = next(args for key, args, _ in ROUND_TRIPS if key == name)
    with pytest.raises(MessageError):
        decoder(name)(encoder(name)(*arguments)[:-1])


# User IDs


@pytest.mark.parametrize("name", UID_ENCODERS)
@pytest.mark.parametrize("uid", ["", "x" * 33, "../x", "a b", "alicé", "a\n", None, b"alice"])
def test_invalid_uid_rejected_on_encode(name, uid):
    with pytest.raises(MessageError):
        UID_ENCODERS[name](uid)


@pytest.mark.parametrize("name", UID_PAYLOADS)
@pytest.mark.parametrize(
    "uid", [b"", b"x" * 33, b"../x", b"a b", "alicé".encode(), b"\xff\xfe", b"a\n"]
)
def test_invalid_uid_rejected_on_decode(name, uid):
    with pytest.raises(MessageError):
        decoder(name)(UID_PAYLOADS[name](uid))


@pytest.mark.parametrize("name", UID_ENCODERS)
def test_longest_uid_accepted(name):
    decoder(name)(UID_ENCODERS[name]("x" * 32))


# SIDs


@pytest.mark.parametrize("length", [0, SID_LEN - 1, SID_LEN + 1])
def test_wrong_sid_length_rejected(length):
    sid = bytes(length)
    with pytest.raises(MessageError, match="SID"):
        messages.encode_end(sid)
    with pytest.raises(MessageError, match="SID"):
        messages.encode_approved(sid, "bob", ENDPOINT)
    with pytest.raises(MessageError, match="SID"):
        messages.decode_end(pack_fields(sid))
    with pytest.raises(MessageError, match="SID"):
        messages.decode_approved(pack_fields(sid, b"bob", HOST, PORT))


@pytest.mark.parametrize("sid", [None, "x" * SID_LEN, bytearray(SID_LEN)])
def test_non_bytes_sid_rejected(sid):
    with pytest.raises(MessageError):
        messages.encode_end(sid)


# Endpoints


@pytest.mark.parametrize("name", ENDPOINT_ENCODERS)
@pytest.mark.parametrize("port", [1, 65535])
def test_port_limits_accepted(name, port):
    decoded = decoder(name)(ENDPOINT_ENCODERS[name](("localhost", port)))
    assert decoded[-1] == ("localhost", port)


@pytest.mark.parametrize("name", ENDPOINT_ENCODERS)
@pytest.mark.parametrize("port", [0, 65536, -1, "80", 80.0, True, None])
def test_invalid_port_rejected_on_encode(name, port):
    with pytest.raises(MessageError, match="port"):
        ENDPOINT_ENCODERS[name](("localhost", port))


@pytest.mark.parametrize("name", ENDPOINT_PAYLOADS)
@pytest.mark.parametrize("port", [b"", b"\x00\x00", b"\x50", b"\x00\x00\x50"])
def test_invalid_port_rejected_on_decode(name, port):
    with pytest.raises(MessageError, match="port"):
        decoder(name)(ENDPOINT_PAYLOADS[name](HOST, port))


@pytest.mark.parametrize("name", ENDPOINT_ENCODERS)
@pytest.mark.parametrize("host", ["a", "x" * 255, "Host-1.example.com"])
def test_valid_host_accepted(name, host):
    assert decoder(name)(ENDPOINT_ENCODERS[name]((host, 80)))[-1] == (host, 80)


@pytest.mark.parametrize("name", ENDPOINT_ENCODERS)
@pytest.mark.parametrize("host", ["", "x" * 256, "höst", "a b", "a/b", "a\n", None, b"a"])
def test_invalid_host_rejected_on_encode(name, host):
    with pytest.raises(MessageError, match="host"):
        ENDPOINT_ENCODERS[name]((host, 80))


@pytest.mark.parametrize("name", ENDPOINT_PAYLOADS)
@pytest.mark.parametrize(
    "host", [b"", b"x" * 256, "höst".encode(), b"\xff", b"a b", b"a/b", b"a\x00"]
)
def test_invalid_host_rejected_on_decode(name, host):
    with pytest.raises(MessageError, match="host"):
        decoder(name)(ENDPOINT_PAYLOADS[name](host, PORT))


@pytest.mark.parametrize("name", ENDPOINT_ENCODERS)
@pytest.mark.parametrize("endpoint", [None, "localhost:80", ("a",), ("a", 80, 1), ["a", 80]])
def test_malformed_endpoint_rejected(name, endpoint):
    with pytest.raises(MessageError, match="endpoint"):
        ENDPOINT_ENCODERS[name](endpoint)


# User lists


def test_empty_list_round_trip():
    assert messages.decode_list_reply(messages.encode_list_reply([])) == []


def test_largest_list_accepted_and_fits_in_a_record():
    uids = [f"{i:032d}" for i in range(MAX_LIST_USERS)]
    payload = messages.encode_list_reply(uids)
    assert len(payload) <= MAX_PAYLOAD_LEN
    assert messages.decode_list_reply(payload) == uids


def test_oversized_list_rejected():
    with pytest.raises(MessageError, match="users"):
        messages.encode_list_reply(["a"] * (MAX_LIST_USERS + 1))
    with pytest.raises(MessageError, match="users"):
        messages.decode_list_reply(pack_fields(*[b"a"] * (MAX_LIST_USERS + 1)))


@pytest.mark.parametrize("uids", ["alice", b"alice", None, {"alice"}])
def test_list_must_be_a_sequence_of_strings(uids):
    with pytest.raises(MessageError):
        messages.encode_list_reply(uids)


# Arbitrary input


@pytest.mark.parametrize("name", DECODERS)
@pytest.mark.parametrize("value", ["text", 5, None, bytearray(b"a")])
def test_non_bytes_payload_rejected(name, value):
    with pytest.raises(MessageError):
        decoder(name)(value)


def test_decoders_survive_random_input():
    rng = random.Random(2026)
    pieces = [b"", b"alice", b"a b", b"\xff", HOST, PORT, SID]

    def random_field():
        return rng.choice([*pieces, rng.randbytes(rng.randrange(40))])

    payloads = [rng.randbytes(rng.randrange(120)) for _ in range(1000)]
    # Well-formed field lists, to reach the checks behind unpacking.
    payloads += [
        pack_fields(*(random_field() for _ in range(rng.randrange(6)))) for _ in range(1000)
    ]

    for payload in payloads:
        for name in DECODERS:
            try:
                decoder(name)(payload)
            except MessageError:
                pass
