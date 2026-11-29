# Owner: Person A (server side)
"""Unambiguous length-prefixed encoding of byte fields."""


class EncodingError(ValueError):
    """Raised when data cannot be encoded or decoded."""


def pack_fields(*fields: bytes) -> bytes:
    """Concatenate fields, each prefixed with its length as 4 big-endian bytes.

    Zero fields encode to b"". Raises EncodingError if a field is not bytes or
    is too long for a 4-byte length.
    """
    raise NotImplementedError


def unpack_fields(data: bytes) -> list[bytes]:
    """Inverse of pack_fields.

    Raises EncodingError on a truncated length prefix, a truncated field, or any
    other input that pack_fields could not have produced.
    """
    raise NotImplementedError
