"""Loading RSA keys from PEM files."""

import re
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from common.config import DEFAULT_CONFIG_PATH

UID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,32}")


class KeyLoadError(Exception):
    """Raised for an invalid user ID or a missing or unusable key file."""


def validate_uid(uid: str) -> None:
    """Require 1 to 32 characters from A-Z, a-z, 0-9, "_" and "-"."""
    if not UID_PATTERN.fullmatch(uid):
        raise KeyLoadError("invalid user ID")


def load_private_key(path: str | Path) -> RSAPrivateKey:
    """Load an unencrypted RSA private key from a PEM file."""
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise KeyLoadError(f"cannot load private key {path}: {error}") from error
    if not isinstance(key, RSAPrivateKey):
        raise KeyLoadError(f"{path} is not an RSA private key")
    return key


def load_public_key(keys_dir: str | Path, uid: str) -> RSAPublicKey:
    """Load <keys_dir>/<uid>.pub.pem.

    The uid is validated first, so the path cannot leave ``keys_dir``. The file
    name must match exactly, including case, even on a case-insensitive file
    system. A relative ``keys_dir`` is resolved against the repo root.
    """
    validate_uid(uid)
    directory = DEFAULT_CONFIG_PATH.parent / keys_dir
    name = f"{uid}.pub.pem"
    try:
        if name not in (entry.name for entry in directory.iterdir()):
            raise KeyLoadError(f"no public key for {uid}")
        key = serialization.load_pem_public_key((directory / name).read_bytes())
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        raise KeyLoadError(f"cannot load public key for {uid}: {error}") from error
    if not isinstance(key, RSAPublicKey):
        raise KeyLoadError(f"public key for {uid} is not an RSA key")
    return key
