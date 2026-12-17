"""The committed fixtures open and verify with this repository's own code, each key derived from the label the fixture
names: the ticket's signature with its public key, each sealed request with the job's key to the plaintext the layout
gives, the reply with the Mac's key, and the token's claims holding three nonces of 43 characters each.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import base64
import hashlib
import json
import os
import unittest

from support import ROOT, P, S, T, ed25519, raw, xwing

FIXTURES = os.path.join(ROOT, "docs", "fixtures")


def load(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return json.load(f)


class TheFixtures(unittest.TestCase):
    def test_the_ticket_verifies_with_its_key_and_its_id_is_the_keys(self):
        f = load("ticket.json")
        key = ed25519(f["keyLabel"])
        self.assertEqual(base64.b64decode(f["publicKey"]), raw(key.public_key()))
        self.assertEqual(f["keyId"], T.key_id(raw(key.public_key())))
        tickets = T.Tickets({f["keyId"]: key.public_key()}, f["payload"]["machine"], clock=lambda: f["payload"]["exp"] - 60)
        self.assertEqual(tickets.check(f["ticket"], "attest"), f["payload"])

    def test_each_request_opens_with_the_jobs_key_to_its_layout(self):
        for name, count in (("request-one-track.json", 1), ("request-two-tracks.json", 2)):
            f = load(name)
            job = xwing(f["jobKeyLabel"])
            self.assertEqual(base64.b64decode(f["jobPublicKey"]), job.public)
            plain = S.SUITE.decrypt(base64.b64decode(f["sealed"]), job.private, info=f["info"].encode())
            self.assertEqual(plain, base64.b64decode(f["plaintext"]))
            version, _, language, tracks = P.parse(plain)
            self.assertEqual(version, 2)
            self.assertEqual(plain[1:1 + P.KEY], xwing(f["clientKeyLabel"]).public)
            self.assertEqual(base64.b64decode(f["clientPublicKey"]), xwing(f["clientKeyLabel"]).public)
            self.assertEqual(language, f["language"])
            self.assertEqual([(t.source, base64.b64encode(t.audio).decode()) for t in tracks],
                             [(t["source"], t["bytes"]) for t in f["tracks"]])
            self.assertEqual(len(tracks), count)
            self.assertEqual(f["info"], "spokenrecord-enclave request v2")

    def test_the_request_of_version_3_opens_to_its_layout_with_each_tracks_state(self):
        f = load("request-states.json")
        plain = S.SUITE.decrypt(base64.b64decode(f["sealed"]), xwing(f["jobKeyLabel"]).private, info=f["info"].encode())
        self.assertEqual(plain, base64.b64decode(f["plaintext"]))
        version, _, language, tracks = P.parse(plain)
        self.assertEqual((version, f["version"], language), (3, 3, f["language"]))
        self.assertEqual(plain[1:1 + P.KEY], xwing(f["clientKeyLabel"]).public)
        self.assertEqual([(t.source, t.audio, t.state, t.ask) for t in tracks],
                         [(t["source"], base64.b64decode(t["bytes"]), None if t["state"] is None else base64.b64decode(t["state"]),
                           t["askBack"]) for t in f["tracks"]])
        self.assertEqual([t.state is None for t in tracks], [False, True])
        self.assertEqual(f["info"], "spokenrecord-enclave request v2")

    def test_the_reply_of_v2_opens_with_the_macs_key_and_holds_each_tracks_three_fields(self):
        f = load("reply-states.json")
        plain = json.loads(S.SUITE.decrypt(base64.b64decode(f["sealed"]), xwing(f["clientKeyLabel"]).private, info=f["info"].encode()))
        self.assertEqual(plain, f["plaintext"])
        self.assertEqual(plain["v"], 2)
        self.assertEqual([(t["voices"], t["stateRefused"], t["state"] is None) for t in plain["tracks"]],
                         [("carried", None, False), ("fresh", "state.bad_version", True)])
        T.b64url_decode(plain["tracks"][0]["state"])

    def test_the_reply_opens_with_the_macs_key(self):
        f = load("reply.json")
        plain = S.SUITE.decrypt(base64.b64decode(f["sealed"]), xwing(f["clientKeyLabel"]).private, info=f["info"].encode())
        self.assertEqual(json.loads(plain), f["plaintext"])
        self.assertEqual(f["info"], "spokenrecord-enclave reply v2")

    def test_the_claims_hold_three_nonces_in_their_order(self):
        f = load("token-claims.json")
        nonces = f["claims"]["eat_nonce"]
        self.assertEqual(len(nonces), 3)
        self.assertTrue(all(len(n) == 43 for n in nonces))
        job = load("request-one-track.json")
        self.assertEqual(nonces[1], T.b64url(hashlib.sha256(base64.b64decode(job["jobPublicKey"])).digest()))
        self.assertEqual(f["claims"]["aud"], S.AUDIENCE)

    def test_no_fixture_holds_a_private_key(self):
        for name in os.listdir(FIXTURES):
            with open(os.path.join(FIXTURES, name)) as f:
                text = f.read()
            self.assertNotIn("PrivateKey", text, name)
            self.assertNotIn("PRIVATE KEY", text, name)


if __name__ == "__main__":
    unittest.main()
