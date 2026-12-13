"""The part's layout of version 2, read by parts.parse: what it takes and each way it refuses.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import struct
import unittest

from support import P, xwing

CLIENT = xwing("a made-up Mac's key").public
K = len(CLIENT)


class TheLayout(unittest.TestCase):
    def test_one_and_two_tracks_read_back_as_built(self):
        for tracks in ([("system", b"abc")], [("microphone", b"m"), ("system", b"s" * 1000)]):
            client, language, read = P.parse(P.build(CLIENT, "uk", tracks))
            self.assertEqual((language, read), ("uk", tracks))
            self.assertIsInstance(client, P.xwing.MLKEM768X25519PublicKey)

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
            "version 1": b"\x01" + good[1:],
            "version 3": b"\x03" + good[1:],
            "version 1's layout, with its 32-byte key": b"\x01" + CLIENT[-32:] + good[1 + K:],
            "too short": good[:20],
            "a key one byte short": good[:K] + good[1 + K:],
            "a key one byte long": good[:1 + K] + b"\x00" + good[1 + K:],
            "a key whose ML-KEM part is out of range": good[:1] + b"\xff" * 1184 + good[1185:],
            "no tracks": good[:3 + K] + b"\x00",
            "three tracks": good[:3 + K] + b"\x03" + good[4 + K:],
            "an unknown source": good[:4 + K] + b"\x07" + good[5 + K:],
            "a track's length past the end": good[:5 + K] + struct.pack(">I", 999) + good[9 + K:],
            "an empty track": good[:5 + K] + struct.pack(">I", 0),
            "bytes after the last track": good + b"!",
            "a truncated header": good[:6 + K],
        }
        for name, plain in cases.items():
            with self.assertRaises(P.BadPart, msg=name):
                P.parse(plain)

    def test_the_lengths_and_the_info_strings(self):
        self.assertEqual((K, P.KEY, P.VERSION), (1216, 1216, 2))
        self.assertEqual((P.REQUEST_INFO, P.REPLY_INFO), (b"spokenrecord-enclave request v2", b"spokenrecord-enclave reply v2"))
        self.assertEqual(len(P.build(CLIENT, "en", [("microphone", b"abc")])), 1 + 1216 + 2 + 1 + 5 + 3)

    def test_the_seconds_header(self):
        self.assertEqual(P.track_seconds_header([{"source": "microphone", "seconds": 600}, {"source": "system", "seconds": 598.24}]),
                         "microphone=600.000;system=598.240")


if __name__ == "__main__":
    unittest.main()
