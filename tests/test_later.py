"""A part answered later: the phone is told that the machine has its part, the connection ends, and the sealed answer waits
in memory, at one size, until the queue says that it is stored. The models, the decoder and the launcher are stood in for
(support.py; STORY-0362).

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import base64
import contextlib
import io
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

from support import (P, Running, S, T, X, FakePipeline, StandInDiariser, a_state, job_id, seal_part, stand_in_pipeline,
                     ticket, xwing)
from test_tls import client_context, context_from_file

CLIENT = xwing("a made-up phone's key")
OTHER_CLIENT = xwing("another made-up phone's key")
MINUTE = [("microphone", b"m4a:60")]
IN_HAND = {"code": "transcribe.in_hand"}
SEALED_SIZE = 1120 + 262_144 + 16        # the encapsulated key, the padded reply, the tag

# What the server's own threads open to write, and connect to, while WATCHED is a list. A hook cannot be taken away again.
WATCHED = None


def watch(event, args):
    if WATCHED is None or event not in ("open", "socket.connect"):
        return
    if "process_request_thread" not in threading.current_thread().name:
        return
    if event == "socket.connect" or (args[2] or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
        WATCHED.append((event, str(args[0 if event == "open" else 1])))


sys.addaudithook(watch)


class Says(FakePipeline):
    """A pipeline whose one segment says this text, or raises this."""

    def __init__(self, text="made-up words", raises=None, hold=None):
        super().__init__(hold)
        self.text, self.raises = text, raises

    def transcribe(self, audio, language, times, state=None):
        out = super().transcribe(audio, language, times, state)
        if self.raises is not None:
            raise self.raises
        out["segments"][0]["text"] = self.text
        return out


def tid_of(tkt):
    return json.loads(T.b64url_decode(tkt.split(".")[0]))["tid"]


def opened(sealed, client=CLIENT):
    return S.SUITE.decrypt(sealed, client.private, info=P.REPLY_INFO)


class Base(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.out = io.StringIO()
        for redirect in (contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)
        self.running = None
        self.make()

    def tearDown(self):
        self.running.close()

    def make(self, pipeline=None, **kwargs):
        if self.running is not None:
            self.running.close()
        self.running = Running(pipeline=pipeline or Says(), clock=lambda: self.now[0], **kwargs)
        self.machine = self.running.machine
        return self.running

    def log(self, event):
        return [line for line in map(json.loads, filter(None, self.out.getvalue().split("\n"))) if line["event"] == event]

    def ready(self):
        return self.running.get_ready()[1]

    def attested(self, **kwargs):
        tkt = ticket(now=self.now[0], **kwargs)
        status, body = self.running.attest(tkt)
        self.assertEqual(status, 200, body)
        return tkt, body["public_key"]

    def send(self, tracks=MINUTE, answer="later", version=2, client=CLIENT, given=None):
        """(the ticket's id, the status, the body) of one part sent, by default to be answered later."""
        tkt, public = given or self.attested()
        headers = {T.HEADER: tkt, "X-Job": job_id(public)}
        if answer is not None:
            headers["X-Answer"] = answer
        status, data, _ = self.running.request("POST", "/transcribe", seal_part(public, client, tracks, version=version), headers)
        return tid_of(tkt), status, data

    def taken(self, *args, **kwargs):
        tid, status, data = self.send(*args, **kwargs)
        self.assertEqual((status, json.loads(data)), (202, IN_HAND))
        return tid

    def until(self, true, what):
        deadline = time.monotonic() + 10
        while not true():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.005)

    def private(self, method, path, tid=None):
        headers = {} if tid is None else {"X-Spoken-Record-Ticket-Id": tid}
        return self.running.request(method, path, b"", headers, port=self.running.ready.server_address[1])

    def sealed(self, tid):
        self.until(lambda: tid in self.ready()["held"], "the answer never waited")
        status, data, reply = self.private("GET", "/sealed", tid)
        self.assertEqual((status, reply.getheader("Content-Type")), (200, "application/octet-stream"))
        return data

    def stored(self, tid):
        status, data, _ = self.private("POST", "/sealed/stored", tid)
        return status, json.loads(data)

    def failed(self, tid):
        self.until(lambda: tid in [f["ticket"] for f in self.ready()["failed"]], "the ticket never failed")
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        return next(f["code"] for f in self.ready()["failed"] if f["ticket"] == tid)


class TheConnection(Base):
    """The phone is answered and its connection ends while the part is still worked on."""

    def raw(self, tkt, public, body):
        return (f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\nX-Job: {job_id(public)}\r\nX-Answer: later\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode() + body

    def ends_early(self, context=None):
        hold = threading.Event()
        self.addCleanup(hold.set)
        self.make(Says(hold=hold), context=context)
        if context is None:
            tkt, public = self.attested()
        else:
            tkt, private = ticket(now=self.now[0]), X.generate()
            public = T.b64url(private[1])
            self.machine.pending[tid_of(tkt)] = (job_id(public), private[0], self.now[0] + 180)
        with socket.create_connection(self.running.open.server_address, timeout=5) as conn:
            if context is not None:
                conn = client_context().wrap_socket(conn)
            conn.sendall(self.raw(tkt, public, seal_part(public, CLIENT, MINUTE)))
            answer = b""
            while chunk := conn.recv(4096):          # to the connection's end, or the five seconds are out
                answer += chunk
            if context is None:                      # it is closed both ways: the machine reads nothing more
                with self.assertRaises(OSError):
                    for _ in range(100):
                        conn.sendall(b"x")
                        time.sleep(0.01)
            conn.close()
        self.assertTrue(answer.startswith(b"HTTP/1.1 202 "), answer)
        self.assertTrue(answer.endswith(json.dumps(IN_HAND).encode()), answer)
        ready = self.ready()
        self.assertEqual((ready["busy"], ready["later"], ready["held"]), (True, [tid_of(tkt)], []), "the work was over, or lost")
        hold.set()
        self.assertEqual(json.loads(opened(self.sealed(tid_of(tkt))))["tracks"][0]["seconds"], 60.0)
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")

    def test_it_ends_at_i_have_it_and_the_work_goes_on(self):
        self.ends_early()

    def test_it_ends_the_same_way_over_tls(self):
        self.ends_early(context_from_file(S.make_tls_pair()[0]))

    def test_a_phone_that_goes_after_its_last_byte_loses_nothing(self):
        decoding, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)
        decode = self.machine.decode
        self.machine.decode = lambda data: (decoding.set(), go_on.wait(10), decode(data))[2]
        send = S.OpenHandler.send

        def gone(handler, status, *args, **kwargs):
            if status == 202:
                handler.wfile = mock.Mock(**{"write.side_effect": ConnectionResetError("made up")})
            return send(handler, status, *args, **kwargs)
        tkt, public = self.attested()
        conn = socket.create_connection(self.running.open.server_address, timeout=5)
        conn.sendall(self.raw(tkt, public, seal_part(public, CLIENT, MINUTE)))
        self.assertTrue(decoding.wait(10))
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()
        with mock.patch.object(S.OpenHandler, "send", gone):
            go_on.set()
            self.sealed(tid_of(tkt))
        self.assertEqual(len(self.machine.pipeline.seen), 1)
        self.assertEqual([line["error"] for line in self.log("request_failed")], ["ConnectionResetError"])
        self.assertEqual(self.ready()["failed"], [])


class TheOrder(Base):
    def test_i_have_it_comes_after_every_track_is_decoded_and_the_ticket_is_listed_then(self):
        lists = []
        decode = self.machine.decode
        self.machine.decode = lambda data: (lists.append((data, self.machine.ready()["later"], self.machine.in_hand)), decode(data))[1]
        send = S.OpenHandler.send

        def sending(handler, status, *args, **kwargs):
            if status == 202:
                lists.append((status, self.machine.ready()["later"], self.machine.in_hand))
            return send(handler, status, *args, **kwargs)
        with mock.patch.object(S.OpenHandler, "send", sending):
            tid = self.taken([("microphone", b"m4a:60"), ("system", b"m4a:61")])
        self.assertEqual(lists, [(b"m4a:60", [], True), (b"m4a:61", [], True), (202, [tid], True)])

    def test_a_track_that_does_not_decode_is_refused_on_the_connection_and_never_listed(self):
        for tracks, code in (([("microphone", b"m4a:60"), ("system", b"not audio")], "transcribe.not_audio"),
                             ([("microphone", b"m4a:721")], "transcribe.too_long")):
            _, status, data = self.send(tracks)
            self.assertEqual((status, json.loads(data)), (400, {"code": code}))
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        self.assertEqual(self.ready(), {"loaded": True, "busy": False, "finished": [], "later": [], "held": [], "failed": []})
        self.assertEqual(self.machine.pipeline.seen, [])

    def test_whenever_the_lock_is_free_a_ticket_taken_is_in_exactly_one_list(self):
        for pipeline, end in ((Says(), "held"), (Says(raises=MemoryError()), "failed"), (Says("x" * 300_000), "failed"),
                              (Says(raises=SystemExit()), "failed")):
            self.make(pipeline)
            machine, seen = self.machine, []

            class Lock:
                lock = threading.Lock()

                def __enter__(self):
                    self.lock.acquire()

                def __exit__(self, *_):
                    seen.append(([*["later"] * len(machine.later), *["held"] * len(machine.held), *["failed"] * len(machine.failed)],
                                 len(machine.finished), machine.in_hand))
                    self.lock.release()
            machine.lock = Lock()
            self.taken()
            self.until(lambda: seen[-1][0] == [end] and not seen[-1][2], f"it never came to {end}")
            states = [s for i, s in enumerate(seen) if i == 0 or s != seen[i - 1]]
            first = next(i for i, s in enumerate(states) if s[0])
            self.assertTrue(all(s[0] == [] for s in states[:first]))
            for lists, finished, in_hand in states[first:]:
                self.assertEqual(len(lists), 1, states)
                self.assertEqual(finished, 1 if lists == ["held"] else 0, states)
                self.assertTrue(in_hand or lists != ["later"], states)
            self.assertEqual(states[first], (["later"], 0, True))


class TheWords(Base):
    """What was said leaves the machine sealed to the part's own key, and in no other way."""

    WORD = "Quittenmarmelade-é"

    def forms(self):
        plain = self.WORD.encode()
        yield from (plain, json.dumps(self.WORD)[1:-1].encode(), plain.hex().encode(), self.WORD.encode("utf-16-le"))
        for pad in range(3):                 # in base64 the same bytes are written in three ways, by where they begin
            text = base64.b64encode(b"\0" * pad + plain).rstrip(b"=")[4 if pad else 0:-1]
            yield from (text, text.translate(bytes.maketrans(b"+/", b"-_")))

    def test_a_marked_word_is_in_nothing_that_leaves_the_machine_unsealed(self):
        hold = threading.Event()
        self.addCleanup(hold.set)
        self.make(Says(self.WORD, hold=hold))
        said = []
        request = self.running.request

        def kept(*args, **kwargs):
            status, data, reply = request(*args, **kwargs)
            said.append(data + json.dumps(reply.getheaders()).encode())
            return status, data, reply
        self.running.request = kept
        tid = self.taken()
        self.ready()
        hold.set()
        sealed = self.sealed(tid)
        self.assertEqual(self.stored(tid), (200, {}))
        self.ready()
        self.assertIn(self.WORD.encode(), opened(sealed), "the marked word was never in the part")
        everything = b"\n".join(said) + self.out.getvalue().encode()
        self.assertIn(b"transcribed", everything)
        for form in self.forms():
            self.assertNotIn(form, everything)

    def test_a_failure_whose_text_holds_a_marked_word_is_told_by_its_code_and_class(self):
        self.make(Says(raises=ValueError(self.WORD)))
        tid = self.taken()
        self.assertEqual(self.failed(tid), "transcribe.failed")
        everything = json.dumps(self.ready()).encode() + self.out.getvalue().encode()
        self.assertIn(b"ValueError", everything)
        for form in self.forms():
            self.assertNotIn(form, everything)

    def test_no_log_line_of_a_later_answer_holds_its_tickets_id(self):
        tids = []
        for pipeline, tracks, version in ((Says(), MINUTE, 2), (Says(raises=ValueError()), MINUTE, 2), (Says("x" * 300_000), MINUTE, 2),
                                          (Says(), [("microphone", b"m4a:60", None, True)], 3)):
            self.make(pipeline)
            tid, status, _ = self.send(tracks, version=version)
            tids.append(tid)
            self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
            if tid in self.ready()["held"]:
                self.sealed(tid)
                self.stored(tid)
        self.assertEqual([len(self.log(e)) for e in ("later_taken", "later_stored", "later_failed", "transcribe_refused")], [3, 1, 2, 1])
        for tid in tids:
            self.assertNotIn(tid, self.out.getvalue())

    def test_what_waits_is_the_sealed_bytes_alone(self):
        self.make(Says(self.WORD))
        tid = self.taken()
        sealed = self.sealed(tid)
        self.assertEqual(self.machine.held, {tid: sealed})
        for form in self.forms():
            self.assertNotIn(form, repr(vars(self.machine)).encode())

    def test_no_file_is_opened_to_write_and_no_connection_is_made(self):
        global WATCHED
        WATCHED = []
        try:
            tid = self.taken([("microphone", b"m4a:60"), ("system", b"m4a:60")])
            self.sealed(tid)
            self.stored(tid)
            self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
            seen = WATCHED
        finally:
            WATCHED = None
        self.assertEqual(seen, [])

    def test_it_opens_with_its_own_key_and_no_other(self):
        first = self.taken()
        self.sealed(first)
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        second = self.taken([("system", b"m4a:30")], client=OTHER_CLIENT)
        a, b = self.sealed(first), self.sealed(second)
        self.assertEqual(json.loads(opened(a))["tracks"][0]["source"], "microphone")
        self.assertEqual(json.loads(opened(b, OTHER_CLIENT))["tracks"][0]["source"], "system")
        for sealed, client in ((a, OTHER_CLIENT), (b, CLIENT), (a[:-1] + bytes([a[-1] ^ 1]), CLIENT),
                               (a[:2000] + bytes([a[2000] ^ 1]) + a[2001:], CLIENT), (os.urandom(len(a)), CLIENT)):
            with self.assertRaises(Exception):
                opened(sealed, client)

    def test_a_state_asked_back_is_refused_before_anything_is_decoded(self):
        decoded = []
        decode = self.machine.decode
        self.machine.decode = lambda data: decoded.append(data) or decode(data)
        audio = b"m4a:60"
        for tracks in ([("microphone", audio, None, True)], [("microphone", audio, None, False), ("system", audio, None, True)],
                       [("microphone", audio, a_state(), True), ("system", audio, None, False)]):
            _, status, data = self.send(tracks, version=3)
            self.assertEqual((status, json.loads(data)), (400, {"code": "transcribe.later_with_state"}))
            self.assertEqual(self.machine.keys_waiting(), 0)
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        self.assertEqual((decoded, self.machine.pipeline.seen), ([], []))
        self.assertEqual(self.ready(), {"loaded": True, "busy": False, "finished": [], "later": [], "held": [], "failed": []})
        self.assertEqual(self.send([("microphone", audio, None, True)], version=3, answer=None)[1], 200, "a direct part may ask")

    def test_a_state_carried_is_used_and_none_is_in_the_answer(self):
        diariser = StandInDiariser()
        self.make(stand_in_pipeline(diariser))
        tid = self.taken([("microphone", b"m4a:60", a_state(silent=101), False)], version=3)
        reply = json.loads(opened(self.sealed(tid)))
        self.assertEqual(reply["v"], 2)
        self.assertEqual([(t["voices"], t["state"]) for t in reply["tracks"]], [("carried", None)])
        self.assertEqual([g["silent_frames"] for g in diariser.given], [101])


class TheSize(Base):
    def test_every_waiting_answer_is_of_one_size_and_is_still_json(self):
        for text in ("x", "made-up words " * 9000, "д" * 100_000):
            self.make(Says(text))
            sealed = self.sealed(self.taken())
            self.assertEqual(len(sealed), SEALED_SIZE)
            plain = opened(sealed)
            self.assertEqual(json.loads(plain)["tracks"][0]["segments"][0]["text"], text)
            self.assertEqual(plain.rstrip(b" ")[-1:], b"}")

    def test_a_reply_of_exactly_the_size_waits_and_one_byte_more_fails(self):
        self.make(Says(""))
        without = len(opened(self.sealed(self.taken())).rstrip(b" "))
        self.make(Says("x" * (262_144 - without)))
        self.assertEqual(opened(self.sealed(self.taken()))[-1:], b"}", "not the full size")
        for text in ("x" * (262_144 - without + 1), "д" * 140_000):       # the second is over in bytes, and not in letters
            self.make(Says(text))
            tid = self.taken()
            self.assertEqual(self.failed(tid), "later.too_large")
            ready = self.ready()
            self.assertEqual((ready["finished"], ready["later"], ready["held"]), ([], [], []))
            self.assertEqual(self.private("GET", "/sealed", tid)[0], 404)


class HowMany(Base):
    def headers_alone(self, answer):
        """The answer to a part whose body is never sent."""
        tkt, public = self.attested()
        with socket.create_connection(self.running.open.server_address, timeout=5) as conn:
            conn.sendall((f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\nX-Job: {job_id(public)}\r\n"
                          f"X-Answer: {answer}\r\nContent-Length: 5000\r\n\r\n").encode())
            answer = b""
            while chunk := conn.recv(4096):
                answer += chunk
        return answer

    def test_the_answer_after_the_32nd_is_refused_with_no_byte_of_its_body_read(self):
        tids = []
        for _ in range(32):
            tids.append(self.taken())
            self.sealed(tids[-1])
            self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        self.assertEqual(self.ready()["held"], tids)
        answer = self.headers_alone("later")
        self.assertTrue(answer.startswith(b"HTTP/1.1 503 "), answer)
        self.assertTrue(answer.endswith(b'{"code": "later.full"}'), answer)
        self.assertEqual(self.machine.keys_waiting(), 0)
        self.assertEqual(self.ready()["held"], tids)
        self.assertEqual(self.send(answer=None)[1], 200, "a part answered directly was refused")
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        self.assertEqual(self.stored(tids[0]), (200, {}))
        tid = self.taken()
        self.sealed(tid)
        self.assertEqual(self.ready()["held"], tids[1:] + [tid])


class TheQueuesPort(Base):
    def test_giving_an_answer_keeps_it_and_stored_removes_that_one_alone(self):
        first = self.taken()
        self.sealed(first)
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        second = self.taken()
        self.sealed(second)
        self.assertEqual(self.sealed(first), self.sealed(first))
        self.assertEqual(self.ready()["held"], [first, second])
        self.assertEqual(self.stored(first), (200, {}))
        self.assertEqual(self.ready()["held"], [second])
        self.assertEqual([f["ticket"] for f in self.ready()["finished"]], [first, second], "its seconds went with it")
        self.assertEqual(self.private("GET", "/sealed", first)[0], 404)
        self.assertEqual(self.stored(first), (404, {"code": "later.not_held"}))
        self.assertEqual([line["held"] for line in self.log("later_stored")], [1])
        self.sealed(second)

    def test_an_id_that_is_not_held_and_no_id_are_not_held(self):
        hold = threading.Event()
        self.addCleanup(hold.set)
        self.make(Says(hold=hold))
        tid = self.taken()
        for asked in (None, "", "another", tid, tid.upper()):
            for method, path in (("GET", "/sealed"), ("POST", "/sealed/stored")):
                status, data, _ = self.private(method, path, asked)
                self.assertEqual((status, json.loads(data)), (404, {"code": "later.not_held"}), (path, asked))
        hold.set()
        self.sealed(tid)

    def test_no_id_and_another_id_reach_neither_of_two_answers_that_wait(self):
        tids = []
        for _ in range(2):
            tids.append(self.taken())
            self.sealed(tids[-1])
            self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        waiting = dict(self.machine.held)
        for asked in (None, "", "another", ",".join(tids), tids[0][:-1], tids[1].upper()):
            for method, path in (("GET", "/sealed"), ("POST", "/sealed/stored")):
                status, data, _ = self.private(method, path, asked)
                self.assertEqual((status, data), (404, b'{"code": "later.not_held"}'), (path, asked))
                self.assertEqual(self.machine.held, waiting, (path, asked))
        self.assertEqual(self.ready()["held"], tids)

    def test_other_methods_and_the_open_port_do_not_serve_them(self):
        tid = self.taken()
        self.sealed(tid)
        for method, path in (("POST", "/sealed"), ("GET", "/sealed/stored"), ("DELETE", "/sealed")):
            status, data, _ = self.private(method, path, tid)
            self.assertEqual((status, json.loads(data)), (404, {"code": "request.not_found"}), (method, path))
        for method, path in (("GET", "/sealed"), ("POST", "/sealed/stored")):
            status, data, _ = self.running.request(method, path, b"", {"X-Spoken-Record-Ticket-Id": tid})
            self.assertEqual((status, json.loads(data)), (404, {"code": "request.not_found"}), (method, path))
        self.assertEqual(self.ready()["held"], [tid])

    def test_a_finished_ticket_is_listed_with_its_seconds_and_its_answer_outlives_the_listing(self):
        tid = self.taken([("microphone", b"m4a:60"), ("system", b"m4a:59.5")])
        self.sealed(tid)
        self.assertEqual(self.ready()["finished"], [{"ticket": tid, "seconds": 119.5}])
        self.now[0] += 13 * 3600
        self.machine.sweep()
        self.assertEqual((self.ready()["finished"], self.ready()["held"]), ([], [tid]))
        self.sealed(tid)

    def test_a_machine_that_starts_again_lists_nothing_and_holds_nothing(self):
        tid = self.taken()
        self.sealed(tid)
        self.make()
        self.assertEqual(self.ready(), {"loaded": True, "busy": False, "finished": [], "later": [], "held": [], "failed": []})
        self.assertEqual(self.private("GET", "/sealed", tid)[0], 404)
        self.assertEqual(self.stored(tid), (404, {"code": "later.not_held"}))


class Failures(Base):
    def test_a_transcription_that_fails_is_listed_as_failed_for_fifteen_minutes(self):
        for raises in (MemoryError("made up"), SystemExit()):       # the second ends the thread past every handler
            self.make(Says(raises=raises))
            tid = self.taken()
            self.assertEqual(self.failed(tid), "transcribe.failed")
            ready = self.ready()
            self.assertEqual((ready["finished"], ready["later"], ready["held"]), ([], [], []))
            self.assertEqual(self.machine.keys_waiting(), 0)
            self.now[0] += 15 * 60 - 1
            self.assertEqual(len(self.ready()["failed"]), 1)
            self.now[0] += 2
            self.assertEqual(self.ready()["failed"], [])
        self.assertEqual([line["error"] for line in self.log("request_failed")], ["MemoryError"], "more was tried on the connection")
        self.assertEqual([line["code"] for line in self.log("later_failed")], ["transcribe.failed"] * 2)

    def test_an_answer_that_waits_is_never_written_over(self):
        tid = self.taken()
        sealed = self.sealed(tid)
        self.now[0] += 3600                  # the ticket's use is forgotten five minutes after it expires
        given = self.attested(tid=tid)
        _, status, data = self.send(given=given)
        self.assertEqual((status, json.loads(data)), (409, {"code": "ticket.used"}))
        self.assertEqual(self.machine.keys_waiting(), 0)
        self.assertEqual((self.ready()["held"], self.sealed(tid)), ([tid], sealed))
        self.assertEqual(len(self.machine.pipeline.seen), 1)


class AnsweredDirectly(Base):
    """Without the header, and with any other value of it, the answer is release 5's, byte for byte."""

    def raw_answer(self, answer, tracks, version):
        tkt, public = self.attested()
        body = seal_part(public, CLIENT, tracks, version=version)
        asked = "" if answer is None else f"X-Answer: {answer}\r\n"
        with mock.patch.object(S, "SUITE", mock.Mock(decrypt=S.SUITE.decrypt, encrypt=lambda plain, key, info: b"sealed " + plain)), \
                mock.patch.object(S.OpenHandler, "date_time_string", lambda _: "a date"), \
                socket.create_connection(self.running.open.server_address, timeout=5) as conn:
            conn.sendall((f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\nX-Job: {job_id(public)}\r\n{asked}"
                          f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            got = b""
            while chunk := conn.recv(4096):
                got += chunk
        self.until(lambda: not self.ready()["busy"], "the machine stayed busy")
        return re.sub(rb"(=|Seconds: )\d+\.\d{3}(?=[;\r])", rb"\1T", got)

    def test_the_bytes_are_release_5s(self):
        two = (b'sealed {"v": 1, "tracks": [{"source": "microphone", "seconds": 60.0, "segments": [{"start": 0.0, "end": 1.0, '
               b'"text": "made-up words", "rawLabel": "speaker_0"}]}], "changed_since_loaded": []}')
        three = (b'sealed {"v": 2, "tracks": [{"source": "microphone", "seconds": 60.0, "segments": [{"start": 0.0, "end": 1.0, '
                 b'"text": "made-up words", "rawLabel": "speaker_0"}], "voices": "fresh", "stateRefused": null, "state": null}], '
                 b'"changed_since_loaded": []}')
        for answer in (None, "now", "Later", "later, now", ""):
            for version, body in ((2, two), (3, three)):
                expected = (b"HTTP/1.1 200 OK\r\nServer: sr-enclave \r\nDate: a date\r\nContent-Type: application/octet-stream\r\n"
                            b"Content-Length: %d\r\nConnection: close\r\nX-Track-Seconds: microphone=T\r\nX-Server-Seconds: T\r\n"
                            b"X-Server-Parts: open=T;decode=T;parakeet=T;walk=T;seal=T\r\n\r\n" % len(body)) + body
                self.assertEqual(self.raw_answer(answer, MINUTE, version), expected, (answer, version))
        ready = self.ready()
        self.assertEqual((len(ready["finished"]), ready["later"], ready["held"], ready["failed"]), (10, [], [], []))

    def test_attest_says_that_the_machine_can_answer_later(self):
        status, body = self.running.attest(ticket(now=self.now[0]))
        self.assertEqual((status, body["answers"], body["layouts"]), (200, ["now", "later"], [2, 3]))


if __name__ == "__main__":
    unittest.main()
