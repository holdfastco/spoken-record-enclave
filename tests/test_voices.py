"""A part of the layout of version 3: each track's state handed to that track's diarisation alone, the reply's version
2 with a state for each track that asked, a state refused or failed on diarised afresh and never failing its part, and
nothing of one part's state left for the next. The server's own Pipeline and join, with Parakeet and Nemotron stood in
for (support.py; STORY-0266, SPRINT-0040's voices' addendum, 3.2 to 3.4).

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import json
import os
import struct
import unittest
from unittest import mock

from support import (DS, ROOT, P, Running, S, StandInDiariser, T, X, a_state, job_id, seal_part, stand_in_pipeline,
                     ticket, xwing)

CLIENT = xwing("a made-up Mac's key")
MIC, SYS = a_state(silent=101), a_state(fifo_frames=40, silent=202)


def opened(data):
    return json.loads(S.SUITE.decrypt(data, CLIENT.private, info=P.REPLY_INFO))


class Voices(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.diariser = StandInDiariser()
        self.lines = []
        self.patch = mock.patch.object(S, "log", lambda event, **numbers: self.lines.append({"event": event, **numbers}))
        self.patch.start()
        self.running = self.make()

    def make(self, diariser=None):
        return Running(pipeline=stand_in_pipeline(diariser or self.diariser), clock=lambda: self.now[0])

    def tearDown(self):
        self.running.close()
        self.patch.stop()

    def send(self, tracks, version=3, language="en"):
        tkt = ticket(now=self.now[0])
        status, body = self.running.attest(tkt)
        self.assertEqual(status, 200, body)
        sealed = seal_part(body["public_key"], CLIENT, tracks, language, version)
        return self.running.request("POST", "/transcribe", sealed,
                                    {T.HEADER: tkt, "X-Job": job_id(body["public_key"])}), sealed

    def events(self, name):
        return [line for line in self.lines if line["event"] == name]

    def test_a_part_of_version_3_is_answered_v2_with_a_state_for_each_track_that_asked(self):
        (status, data, reply), sealed = self.send([("microphone", b"m4a:600", MIC, True), ("system", b"m4a:600", SYS, True)])
        self.assertEqual(status, 200)
        body = opened(data)
        self.assertEqual(body["v"], 2)
        for track in body["tracks"]:
            self.assertEqual((track["voices"], track["stateRefused"]), ("carried", None))
            self.assertEqual(set(track), {"source", "seconds", "segments", "voices", "stateRefused", "state"})
        handed = [T.b64url_decode(t["state"]) for t in body["tracks"]]
        self.assertEqual([DS.read(s)["silent_frames"] for s in handed], [1, 2], "each track's own call's state")
        # The states, handed in and handed out, are in the sealed bodies alone: not in the clear in the reply, its
        # headers or the log.
        clear = data + json.dumps(reply.getheaders()).encode() + json.dumps(self.lines).encode()
        for state in [MIC, SYS] + handed:
            self.assertNotIn(state[10:4096], clear)
            self.assertNotIn(T.b64url(state)[:4096].encode(), clear)
        self.assertNotIn(MIC[10:4096], sealed)
        [line] = self.events("transcribed")
        self.assertEqual((line["layout"], line["states_carried"], line["states_refused"], line["states_out"]), (3, 2, 0, 2))

    def test_each_tracks_state_goes_to_its_own_tracks_diarisation_alone(self):
        (status, _, _), _ = self.send([("microphone", b"m4a:600", MIC, True), ("system", b"m4a:600", SYS, True)])
        self.assertEqual(status, 200)
        given = self.diariser.given
        self.assertEqual(len(given), 2)
        self.assertEqual([g["silent_frames"] for g in given], [101, 202])
        (status, _, _), _ = self.send([("microphone", b"m4a:600", None, True), ("system", b"m4a:600", SYS, True)])
        self.assertEqual([None if g is None else g["silent_frames"] for g in self.diariser.given[2:]], [None, 202])

    def test_the_byte_that_asks_for_the_state_back(self):
        (status, data, _), _ = self.send([("microphone", b"m4a:600", MIC, False), ("system", b"m4a:600", None, True)])
        self.assertEqual(status, 200)
        mic, system = opened(data)["tracks"]
        self.assertEqual((mic["voices"], mic["state"]), ("carried", None))
        self.assertEqual(system["voices"], "fresh")
        self.assertIsNotNone(system["state"])
        self.assertEqual(self.events("state_not_written"), [])
        plain = P.build(CLIENT.public, "en", [("microphone", b"m4a:600", None, True)], 3)
        tkt = ticket(now=self.now[0])
        _, body = self.running.attest(tkt)
        sealed = S.SUITE.encrypt(plain[:-1] + b"\x02", X.public_key(T.b64url_decode(body["public_key"])), info=P.REQUEST_INFO)
        status, data, _ = self.running.request("POST", "/transcribe", sealed, {T.HEADER: tkt, "X-Job": job_id(body["public_key"])})
        self.assertEqual((status, json.loads(data)), (400, {"code": "transcribe.bad_part"}))

    def test_a_state_asked_back_and_not_handed_out_is_null_and_logged(self):
        self.running.close()
        self.running = self.make(StandInDiariser(hands_out=None))
        (status, data, _), _ = self.send([("microphone", b"m4a:20", None, True)])
        self.assertEqual(status, 200)
        self.assertIsNone(opened(data)["tracks"][0]["state"])
        self.assertEqual(len(self.events("state_not_written")), 1)

    def test_a_refused_state_is_diarised_afresh_and_the_reply_says_why(self):
        cases = [(b"\x02" + MIC[1:], "state.bad_version"), (MIC[:-1], "state.bad_length"),
                 (MIC[:10] + struct.pack("<f", float("nan")) + MIC[14:], "state.bad_number")]
        for state, code in cases:
            before = len(self.diariser.given)
            (status, data, _), _ = self.send([("microphone", b"m4a:600", state, True)])
            self.assertEqual(status, 200, code)
            [track] = opened(data)["tracks"]
            self.assertEqual((track["voices"], track["stateRefused"]), ("fresh", code))
            self.assertIsNotNone(track["state"], "a fresh run still hands out its state")
            self.assertEqual(self.diariser.given[before:], [None], f"the stand-in was given a refused state: {code}")
        self.assertEqual([line["code"] for line in self.events("state_refused")], [c for _, c in cases])
        self.assertEqual([(l["states_carried"], l["states_refused"]) for l in self.events("transcribed")], [(0, 1)] * 3)

    def test_a_state_the_diariser_fails_on_is_diarised_again_from_a_fresh_state(self):
        self.running.close()
        diariser = StandInDiariser(raise_with_state=True)
        self.running = self.make(diariser)
        (status, data, _), _ = self.send([("microphone", b"m4a:600", MIC, True)])
        self.assertEqual(status, 200)
        [track] = opened(data)["tracks"]
        self.assertEqual((track["voices"], track["stateRefused"]), ("fresh", "state.failed"))
        self.assertEqual([None if g is None else "a state" for g in diariser.given], ["a state", None])
        [line] = self.events("state_refused")
        self.assertEqual((line["code"], line["error"]), ("state.failed", "FloatingPointError"))

    def test_a_diariser_that_fails_with_no_state_fails_the_part(self):
        self.running.close()
        self.running = self.make(StandInDiariser(raise_always=True))
        (status, data, _), _ = self.send([("microphone", b"m4a:600", None, True)])
        self.assertEqual((status, json.loads(data)), (500, {"code": "transcribe.failed"}))
        self.assertEqual(self.events("state_refused"), [])

    def test_nothing_of_one_parts_state_reaches_the_next(self):
        machine = self.running.machine
        fields = set(vars(machine))
        (status, _, _), _ = self.send([("microphone", b"m4a:600", MIC, True), ("system", b"m4a:600", SYS, True)])
        self.assertEqual(status, 200)
        (status, _, _), _ = self.send([("microphone", b"m4a:600", None, True), ("system", b"m4a:600", None, False)])
        self.assertEqual(status, 200)
        self.assertEqual(self.diariser.given[2:], [None, None], "a later part was given an earlier part's state")
        self.assertEqual(set(vars(machine)), fields, "the Machine gained a field")
        held = json.dumps({k: repr(v) for k, v in vars(machine).items()}) + repr(vars(machine.pipeline))
        self.assertNotIn(repr(MIC[10:64]), held)

    def test_a_part_of_version_2_is_answered_v1_in_release_3s_shape_and_its_state_dropped(self):
        (status, data, _), _ = self.send([("microphone", b"m4a:600")], version=2)
        self.assertEqual(status, 200)
        body = opened(data)
        with open(os.path.join(ROOT, "docs", "fixtures", "reply.json")) as f:
            release_3 = json.load(f)["plaintext"]
        self.assertEqual(body["v"], 1)
        self.assertEqual(set(body), set(release_3))
        self.assertEqual([set(t) for t in body["tracks"]], [set(t) for t in release_3["tracks"]])
        self.assertEqual(self.diariser.given, [None])
        [line] = self.events("transcribed")
        self.assertEqual((line["layout"], line["states_out"]), (2, 0))

    def test_a_first_byte_of_1_or_4_is_a_bad_part(self):
        for version in (1, 4):
            plain = bytes([version]) + P.build(CLIENT.public, "en", [("microphone", b"m4a:1", None, False)], 3)[1:]
            tkt = ticket(now=self.now[0])
            _, body = self.running.attest(tkt)
            sealed = S.SUITE.encrypt(plain, X.public_key(T.b64url_decode(body["public_key"])), info=P.REQUEST_INFO)
            status, data, _ = self.running.request("POST", "/transcribe", sealed, {T.HEADER: tkt, "X-Job": job_id(body["public_key"])})
            self.assertEqual((status, json.loads(data)), (400, {"code": "transcribe.bad_part"}), version)
        self.assertEqual(self.diariser.given, [])

    def test_a_part_with_two_full_states_fits_under_the_limit(self):
        longest = a_state(fifo_frames=40)
        self.assertEqual(len(longest), 634_378)
        audio = b"m4a:600" + b" " * (2_400_000 - 7)
        tracks = [("microphone", audio, longest, True), ("system", audio, longest, True)]
        (status, data, _), sealed = self.send(tracks)
        self.assertLess(len(sealed), S.MAX_BODY)
        self.assertEqual(status, 200)
        self.assertEqual([t["voices"] for t in opened(data)["tracks"]], ["carried", "carried"])


if __name__ == "__main__":
    unittest.main()
