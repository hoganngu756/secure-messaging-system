# Owner: Person A (server side)
"""Placeholders for record-layer properties. Remove the mark as each is written."""

import pytest

pytestmark = pytest.mark.skip(reason="records not implemented yet")


def test_round_trip():
    pass


def test_tampered_record_rejected():
    pass


def test_replayed_seq_rejected():
    pass


def test_reordered_seq_rejected():
    pass


def test_wrong_direction_key_rejected():
    pass
