"""The X-Wing sealing agrees with Apple's CryptoKit, the library a Mac seals with: the keys CryptoKit made from the
fixtures' labels are the keys support.xwing makes from them, and the part CryptoKit laid out and sealed,
docs/fixtures/request-cryptokit.json, written by tests/cryptokit/fixtures.swift, opens with this server's own suite and
reads as version 2. The other direction, CryptoKit opening what this repository sealed, is that Swift file's own check.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import base64
import json
import os
import unittest

from support import ROOT, P, S, X, xwing

FIXTURE = os.path.join(ROOT, "docs", "fixtures", "request-cryptokit.json")


def load():
    with open(FIXTURE) as f:
        return json.load(f)


class SealedByCryptoKit(unittest.TestCase):
    def setUp(self):
        self.f = load()
        self.job = xwing(self.f["jobKeyLabel"])
        self.sealed = base64.b64decode(self.f["sealed"])

    def test_it_was_sealed_by_cryptokit(self):
        self.assertTrue(self.f["sealedBy"].startswith("CryptoKit, macOS "), self.f["sealedBy"])

    def test_the_same_label_makes_the_same_key_in_both_libraries(self):
        self.assertEqual(base64.b64decode(self.f["jobPublicKey"]), self.job.public)
        self.assertEqual(base64.b64decode(self.f["clientPublicKey"]), xwing(self.f["clientKeyLabel"]).public)
        self.assertEqual(len(self.job.public), X.LENGTH)

    def test_it_opens_with_the_servers_suite_and_reads_as_version_2(self):
        self.assertEqual(self.f["info"], P.REQUEST_INFO.decode())
        plain = S.SUITE.decrypt(self.sealed, self.job.private, info=P.REQUEST_INFO)
        self.assertEqual(plain, base64.b64decode(self.f["plaintext"]))
        self.assertEqual(len(self.sealed), 1120 + len(plain) + 16)
        version, client, language, tracks = P.parse(plain)
        self.assertEqual(version, 2)
        self.assertEqual(plain[1:1 + P.KEY], xwing(self.f["clientKeyLabel"]).public)
        self.assertEqual(language, self.f["language"])
        self.assertEqual([(t.source, base64.b64encode(t.audio).decode()) for t in tracks],
                         [(t["source"], t["bytes"]) for t in self.f["tracks"]])
        # the reply sealed to the key CryptoKit made opens with the key made here from the same label
        reply = S.SUITE.encrypt(b'{"v": 1}', client, info=P.REPLY_INFO)
        self.assertEqual(S.SUITE.decrypt(reply, xwing(self.f["clientKeyLabel"]).private, info=P.REPLY_INFO), b'{"v": 1}')

    def test_it_opens_with_nothing_else(self):
        tries = {
            "another key": (self.sealed, xwing("another job's key").private, P.REQUEST_INFO),
            "the Mac's key": (self.sealed, xwing(self.f["clientKeyLabel"]).private, P.REQUEST_INFO),
            "version 1's info": (self.sealed, self.job.private, b"spokenrecord-enclave request v1"),
            "a byte of the encapsulated key changed": (bytes([self.sealed[0] ^ 1]) + self.sealed[1:], self.job.private,
                                                       P.REQUEST_INFO),
            "a byte of the ciphertext changed": (self.sealed[:-1] + bytes([self.sealed[-1] ^ 1]), self.job.private,
                                                 P.REQUEST_INFO),
        }
        for name, (sealed, key, info) in tries.items():
            with self.assertRaises(Exception, msg=name):
                S.SUITE.decrypt(sealed, key, info=info)


class TheKeys(unittest.TestCase):
    def test_a_public_key_is_only_1216_bytes_split_at_1184(self):
        key = xwing("a made-up key").public
        X.public_key(key)
        for wrong in (key[:-1], key + b"\x00", key[32:], b""):
            with self.assertRaises(ValueError):
                X.public_key(wrong)

    def test_a_new_pair_seals_and_opens(self):
        private, public = X.generate()
        self.assertEqual(len(public), 1216)
        sealed = S.SUITE.encrypt(b"words", X.public_key(public), info=P.REPLY_INFO)
        self.assertEqual(len(sealed), 1120 + 5 + 16)
        self.assertEqual(S.SUITE.decrypt(sealed, private, info=P.REPLY_INFO), b"words")


if __name__ == "__main__":
    unittest.main()
