"""The part's layouts of version 2 and 3, read by parts.parse: what each takes and each way it refuses.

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
            version, client, language, read = P.parse(P.build(CLIENT, "uk", tracks))
            self.assertEqual((version, language, read), (2, "uk", [P.Track(s, d) for s, d in tracks]))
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
            "version 3, which has a state's length after each track": b"\x03" + good[1:],
            "version 4": b"\x04" + good[1:],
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

    def test_a_key_whose_x25519_half_is_of_low_order_is_refused(self):
        # The seven X25519 values of low order, as libsodium lists them: 0, 1, the two of order 8, and p - 1, p and
        # p + 1; and 0 with its top bit set, which X25519 reads as 0.
        p = 2**255 - 19
        lows = {
            "32 zero bytes": bytes(32),
            "1": (1).to_bytes(32, "little"),
            "the first of order 8": bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            "the second of order 8": bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            "p - 1": (p - 1).to_bytes(32, "little"),
            "p": p.to_bytes(32, "little"),
            "p + 1": (p + 1).to_bytes(32, "little"),
            "0 with its top bit set": bytes(31) + b"\x80",
        }
        for version, track in ((2, ("microphone", b"abc")), (3, ("microphone", b"abc", None, False))):
            P.parse(P.build(CLIENT, "en", [track], version=version))
            for name, low in lows.items():
                with self.assertRaises(P.BadPart, msg=f"version {version}, {name}"):
                    P.parse(P.build(CLIENT[:-32] + low, "en", [track], version=version))

    def test_version_3_reads_each_tracks_state_and_whether_it_is_asked_back(self):
        tracks = [("microphone", b"m" * 10, b"a state", True), ("system", b"s" * 5, None, False)]
        plain = P.build(CLIENT, "en", tracks, 3)
        self.assertEqual(len(plain), 1 + K + 2 + 1 + (5 + 10 + 4 + 7 + 1) + (5 + 5 + 4 + 0 + 1))
        version, _, language, read = P.parse(plain)
        self.assertEqual((version, language), (3, "en"))
        self.assertEqual(read, [P.Track("microphone", b"m" * 10, b"a state", True), P.Track("system", b"s" * 5, None, False)])

    def test_each_malformed_part_of_version_3_is_refused(self):
        good = P.build(CLIENT, "en", [("microphone", b"abc", b"st", True)], 3)
        after_audio = 4 + K + 5 + 3
        cases = {
            "no state's length": good[:after_audio],
            "a state's length past the end": good[:after_audio] + struct.pack(">I", 99) + good[after_audio + 4:],
            "no byte asking for the state": good[:-1],
            "a byte of 2 asking for the state": good[:-1] + b"\x02",
            "bytes after the last track": good + b"\x00",
        }
        for name, plain in cases.items():
            with self.assertRaises(P.BadPart, msg=name):
                P.parse(plain)
        P.parse(good)

    def test_the_lengths_and_the_info_strings(self):
        self.assertEqual((K, P.KEY, P.VERSION), (1216, 1216, 2))
        self.assertEqual((P.REQUEST_INFO, P.REPLY_INFO), (b"spokenrecord-enclave request v2", b"spokenrecord-enclave reply v2"))
        self.assertEqual(len(P.build(CLIENT, "en", [("microphone", b"abc")])), 1 + 1216 + 2 + 1 + 5 + 3)

    def test_the_seconds_header(self):
        self.assertEqual(P.track_seconds_header([{"source": "microphone", "seconds": 600}, {"source": "system", "seconds": 598.24}]),
                         "microphone=600.000;system=598.240")


if __name__ == "__main__":
    unittest.main()
