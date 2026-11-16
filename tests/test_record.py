import unittest
from common.record import Direction, RecordError, DATA


def pair():
    return Direction(b"e" * 32, b"m" * 32), Direction(b"e" * 32, b"m" * 32)


class RecordTests(unittest.TestCase):
    def test_roundtrip(self):
        s, r = pair()
        self.assertEqual(r.open(s.seal(DATA, b"hello")), (DATA, b"hello"))

    def test_tamper(self):
        s, r = pair()
        rec = bytearray(s.seal(DATA, b"hello"))
        rec[-40] ^= 1
        with self.assertRaises(RecordError):
            r.open(bytes(rec))

    def test_replay(self):
        s, r = pair()
        rec = s.seal(DATA, b"hi")
        r.open(rec)
        with self.assertRaises(RecordError):
            r.open(rec)


if __name__ == "__main__":
    unittest.main()
