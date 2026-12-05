"""Unambiguous length-prefixed encoding of byte fields."""

PREFIX_LEN = 4
MAX_FIELD_LEN = 2 ** (8 * PREFIX_LEN) - 1


class EncodingError(ValueError):
    """Raised when data cannot be encoded or decoded."""


def pack_fields(*fields: bytes) -> bytes:
    """Concatenate fields, each prefixed with its length as 4 big-endian bytes.

    Zero fields encode to b"". Raises EncodingError if a field is not bytes or
    is too long for a 4-byte length.
    """
    parts: list[bytes] = []
    for field in fields:
        if not isinstance(field, bytes):
            raise EncodingError(f"field must be bytes, not {type(field).__name__}")
        if len(field) > MAX_FIELD_LEN:
            raise EncodingError("field is too long for a 4-byte length prefix")
        parts.append(len(field).to_bytes(PREFIX_LEN, "big"))
        parts.append(field)
    return b"".join(parts)


def unpack_fields(data: bytes) -> list[bytes]:
    """Inverse of pack_fields.

    Raises EncodingError on a truncated length prefix, a truncated field, or any
    other input that pack_fields could not have produced. The number of fields is
    not checked; callers must verify they received as many as they expect.
    """
    if not isinstance(data, bytes):
        raise EncodingError(f"data must be bytes, not {type(data).__name__}")
    fields: list[bytes] = []
    offset = 0
    while offset < len(data):
        start = offset + PREFIX_LEN
        if start > len(data):
            raise EncodingError("truncated length prefix")
        end = start + int.from_bytes(data[offset:start], "big")
        if end > len(data):
            raise EncodingError("truncated field")
        fields.append(data[start:end])
        offset = end
    return fields
