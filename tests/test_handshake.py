# Owner: Person B (peer side + MTD)
"""Placeholders for handshake properties. Remove the mark as each is written."""

import pytest

pytestmark = pytest.mark.skip(reason="handshake not implemented yet")


@pytest.mark.parametrize("case", ["zero", "one", "p_minus_1"])
def test_dh_range_check_rejects(case):
    """check_dh_value rejects 0, 1 and p - 1."""


def test_sid_not_burned_by_copied_first_message():
    pass


def test_third_user_cannot_use_another_pairs_sid():
    pass
