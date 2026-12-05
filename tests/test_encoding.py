import pytest

from common import encoding
from common.encoding import EncodingError, pack_fields, unpack_fields


@pytest.mark.parametrize(
    "fields",
    [
        [],
        [b""],
        [b"", b""],
        [b"alice"],
        [b"alice", b"", b"\x00\x00\x00\x04", bytes(range(256))],
        [b"x" * 70_000],
    ],
)
def test_round_trip(fields):
    assert unpack_fields(pack_fields(*fields)) == fields


def test_wire_format():
    assert pack_fields(b"ab", b"") == b"\x00\x00\x00\x02ab\x00\x00\x00\x00"


def test_no_fields_encode_to_empty():
    assert pack_fields() == b""


def test_field_boundaries_are_unambiguous():
    assert pack_fields(b"ab", b"c") != pack_fields(b"a", b"bc")
    assert pack_fields(b"abc") != pack_fields(b"ab", b"c")


@pytest.mark.parametrize(
    "data",
    [
        b"\x00",                          # partial prefix
        b"\x00\x00\x00",                  # partial prefix
        b"\x00\x00\x00\x01",              # field missing
        b"\x00\x00\x00\x05abcd",          # field one byte short
        b"\xff\xff\xff\xffabc",           # huge claimed length
        pack_fields(b"ok") + b"\x00",     # trailing byte
    ],
)
def test_malformed_data_rejected(data):
    with pytest.raises(EncodingError):
        unpack_fields(data)


@pytest.mark.parametrize("value", ["text", 5, None, bytearray(b"a"), memoryview(b"a")])
def test_non_bytes_rejected(value):
    with pytest.raises(EncodingError):
        pack_fields(value)
    with pytest.raises(EncodingError):
        unpack_fields(value)


def test_oversized_field_rejected(monkeypatch):
    # Lower the limit rather than allocate 4 GiB.
    monkeypatch.setattr(encoding, "MAX_FIELD_LEN", 3)
    assert pack_fields(b"abc")
    with pytest.raises(EncodingError):
        pack_fields(b"abcd")
