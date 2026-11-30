"""The part's layout of version 1, read by parts.parse: what it takes and each way it refuses.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import struct
import unittest

from support import P

CLIENT = bytes(range(32))


class TheLayout(unittest.TestCase):
    def test_one_and_two_tracks_read_back_as_built(self):
        for tracks in ([("system", b"abc")], [("microphone", b"m"), ("system", b"s" * 1000)]):
            client, language, read = P.parse(P.build(CLIENT, "uk", tracks))
            self.assertEqual((client, language, read), (CLIENT, "uk", tracks))

    def test_every_language_of_the_model_is_taken_and_no_other(self):
        self.assertEqual(len(P.LANGUAGES), 25)
        for language in P.LANGUAGES:
            P.parse(P.build(CLIENT, language, [("microphone", b"x")]))
        for language in ("xx", "EN", "zh"):
            with self.assertRaises(P.BadPart):
                P.parse(P.build(CLIENT, language, [("microphone", b"x")]))

    def test_each_malformed_part_is_refused(self):
        good = P.build(CLIENT, "en", [("microphone", b"abc")])
        cases = {
            "another version": b"\x02" + good[1:],
            "too short": good[:20],
            "no tracks": good[:35] + b"\x00",
            "three tracks": good[:35] + b"\x03" + good[36:],
            "an unknown source": good[:36] + b"\x07" + good[37:],
            "a track's length past the end": good[:37] + struct.pack(">I", 999) + good[41:],
            "an empty track": good[:37] + struct.pack(">I", 0),
            "bytes after the last track": good + b"!",
            "a truncated header": good[:38],
        }
        for name, plain in cases.items():
            with self.assertRaises(P.BadPart, msg=name):
                P.parse(plain)

    def test_the_seconds_header(self):
        self.assertEqual(P.track_seconds_header([{"source": "microphone", "seconds": 600}, {"source": "system", "seconds": 598.24}]),
                         "microphone=600.000;system=598.240")


if __name__ == "__main__":
    unittest.main()
