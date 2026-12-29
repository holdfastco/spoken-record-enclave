"""The server's every refusal by its own code, its jobs' keys, its busy part, its two ports and its replies, with the
models, the decoder and the launcher stood in for (support.py).

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import base64
import http.client
import json
import socket
import threading
import time
import unittest

from support import (INSTANCE, OTHER_KEY, PROJECT, QUEUE_KID, QUEUE_RAW, FakeLauncher, FakePipeline, P, Running,
                     S, T, X, ed25519, job_id, keys_file, raw, seal_part, ticket, xwing)

CLIENT = xwing("a made-up Mac's key")


def opened_reply(data):
    return json.loads(S.SUITE.decrypt(data, CLIENT.private, info=P.REPLY_INFO))


class Base(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.running = self.make()

    def make(self, **kwargs):
        kwargs.setdefault("clock", lambda: self.now[0])
        return Running(**kwargs)

    def tearDown(self):
        self.running.close()

    def ticket(self, **kwargs):
        kwargs.setdefault("now", self.now[0])
        return ticket(**kwargs)

    def attested(self, tkt=None):
        tkt = tkt or self.ticket()
        status, body = self.running.attest(tkt)
        self.assertEqual(status, 200, body)
        return tkt, body["public_key"]

    def send(self, tkt, public, tracks, language="en", job=None, headers=None, version=2):
        body = seal_part(public, CLIENT, tracks, language, version)
        h = {T.HEADER: tkt, "X-Job": job or job_id(public), "Content-Type": "application/octet-stream"}
        h.update(headers or {})
        return self.running.request("POST", "/transcribe", body, h)


class TheTicketTable(Base):
    """Each row of the ticket table, in its order, on both routes: its own status and code, and no key made."""

    def cases(self):
        n = self.now[0]
        return [
            (None, 401, "ticket.missing"),
            ("not-a-ticket", 401, "ticket.malformed"),
            ("e30.e30.e30", 401, "ticket.malformed"),
            (T.b64url(b'{"v": 1}') + "." + T.b64url(b"x" * 64), 401, "ticket.malformed"),
            (ticket(payload={"v": 1, "kid": QUEUE_KID, "tid": "t", "machine": INSTANCE, "rec": "r", "part": "1",
                             "exp": int(n + 60)}), 401, "ticket.malformed"),
            (self.ticket(key=OTHER_KEY, kid=T.key_id(raw(OTHER_KEY.public_key()))), 401, "ticket.unknown_key"),
            (self.ticket(key=OTHER_KEY), 401, "ticket.bad_signature"),
            (self.ticket(machine="9876543210987654321"), 403, "ticket.other_machine"),
            (self.ticket(exp=int(n - 6)), 403, "ticket.expired"),
            (self.ticket(exp=int(n + 15 * 60 + 1)), 403, "ticket.too_far_ahead"),
        ]

    def test_attest_refuses_each_row_by_its_own_code_and_makes_no_key(self):
        for tkt, status, code in self.cases():
            got, body = self.running.attest(tkt)
            self.assertEqual((got, body), (status, {"code": code}), code)
            self.assertEqual(self.running.machine.keys_waiting(), 0, code)
        self.assertEqual(self.running.launcher.asked, [], "a refused ticket asked the launcher for a token")

    def test_transcribe_refuses_each_row_by_its_own_code(self):
        for tkt, status, code in self.cases():
            headers = {T.HEADER: tkt} if tkt else {}
            got, data, _ = self.running.request("POST", "/transcribe", b"x", headers)
            self.assertEqual((got, json.loads(data)), (status, {"code": code}), code)
        self.assertFalse(self.running.get_ready()[1]["busy"])

    def test_within_the_grace_an_expired_ticket_still_passes(self):
        status, _ = self.running.attest(self.ticket(exp=int(self.now[0] - 4)))
        self.assertEqual(status, 200)

    def test_a_ticket_used_twice_is_refused_on_each_route(self):
        tkt, public = self.attested()
        status, body = self.running.attest(tkt)
        self.assertEqual((status, body), (409, {"code": "ticket.used"}))
        self.assertEqual(self.running.machine.keys_waiting(), 1, "the second attest made a key")
        status, data, _ = self.send(tkt, public, [("microphone", b"m4a:600")])
        self.assertEqual(status, 200)
        status, data, _ = self.send(tkt, public, [("microphone", b"m4a:600")])
        self.assertEqual((status, json.loads(data)), (409, {"code": "ticket.used"}))

    def test_a_ticket_of_another_projects_key_is_unknown(self):
        self.running.close()
        tickets = T.Tickets(T.load_keys(keys_file(project="another-project"), PROJECT), INSTANCE)
        self.assertEqual(tickets.keys, {})
        self.running = self.make()
        self.running.machine.tickets = tickets
        status, body = self.running.attest(self.ticket())
        self.assertEqual((status, body), (401, {"code": "ticket.unknown_key"}))

    def test_used_tickets_are_forgotten_five_minutes_after_they_expire(self):
        tkt, _ = self.attested()
        self.assertEqual(len(self.running.machine.tickets.used["attest"]), 1)
        self.now[0] += 180 + 5 * 60 + 1
        self.running.machine.tickets.check(self.ticket(), "attest")
        self.assertEqual(len(self.running.machine.tickets.used["attest"]), 1, "the old ticket was not forgotten")


class TheKeysFile(unittest.TestCase):
    def test_a_keys_id_must_be_its_keys(self):
        with self.assertRaises(ValueError):
            T.load_keys(keys_file(entries=[{"kid": "0" * 16, "key": base64.b64encode(QUEUE_RAW).decode()}]), PROJECT)

    def test_at_most_two_keys_under_a_project(self):
        entries = [{"kid": T.key_id(raw(k.public_key())), "key": base64.b64encode(raw(k.public_key())).decode()}
                   for k in (OTHER_KEY, ed25519("a third"), ed25519("a fourth"))]
        with self.assertRaises(ValueError):
            T.load_keys(keys_file(entries=entries), PROJECT)

    def test_the_images_file_holds_at_most_two_keys_under_each_project(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server", "ticket-keys.json")
        with open(path) as f:
            data = json.load(f)
        for project, entries in data.items():
            self.assertLessEqual(len(T.load_keys(json.dumps(data), project)), 2)

    def test_the_images_file_holds_staging_and_production_each_with_its_one_key(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server", "ticket-keys.json")
        with open(path) as f:
            text = f.read()
        self.assertEqual(set(json.loads(text)), {"spokenrecord-staging", "spokenrecord-production"})
        self.assertEqual(set(T.load_keys(text, "spokenrecord-staging")), {"74e14e39428f6199"})
        self.assertEqual(set(T.load_keys(text, "spokenrecord-production")), {"3caa7ba24ad4c8a4"})


class NoIdentity(Base):
    def make(self, **kwargs):
        return Running(identity=False, loaded=False)

    def test_with_no_token_at_start_every_request_is_no_identity(self):
        for method, path in (("POST", "/attest"), ("POST", "/transcribe"), ("GET", "/ready"), ("GET", "/")):
            status, data, _ = self.running.request(method, path, b"", {T.HEADER: ticket()})
            self.assertEqual((status, json.loads(data)), (503, {"code": "server.no_identity"}), path)
        self.assertEqual(self.running.get_ready()[1], {"loaded": False, "busy": False, "finished": [], "later": [], "held": [],
                                                      "failed": []})

    def test_identity_is_read_from_the_launchers_token(self):
        self.assertEqual(S.identity(FakeLauncher()), (PROJECT, INSTANCE))
        self.assertIsNone(S.identity(FakeLauncher(gives=False)))


class Attest(Base):
    def test_the_token_binds_the_callers_nonce_the_jobs_key_and_the_tls_key_in_that_order(self):
        tkt = self.ticket()
        status, body = self.running.attest(tkt, nonce="A" * 43)
        self.assertEqual(status, 200)
        [nonces] = self.running.launcher.asked
        self.assertEqual(nonces, ["A" * 43, job_id(body["public_key"]), self.running.third])
        self.assertEqual(set(body), {"token", "public_key", "layouts", "answers"})
        self.assertEqual(body["layouts"], [2, 3])
        self.assertEqual(len(T.b64url_decode(body["public_key"])), 1216)
        X.public_key(T.b64url_decode(body["public_key"]))   # an X-Wing public key, which builds

    def test_a_bad_nonce_is_refused(self):
        for nonce in ("short", "A" * 44, "A" * 42 + "=", 7):
            status, body = self.running.attest(self.ticket(), nonce=nonce)
            self.assertEqual((status, body), (400, {"code": "attest.bad_nonce"}), nonce)
        self.assertEqual(self.running.machine.keys_waiting(), 0)

    def test_no_token_from_the_launcher_keeps_no_key_and_leaves_the_ticket_to_ask_again(self):
        self.running.close()
        launcher = FakeLauncher(gives=False)
        self.running = self.make(launcher=launcher)
        tkt = self.ticket()
        status, body = self.running.attest(tkt)
        self.assertEqual((status, body), (503, {"code": "attest.no_token"}))
        self.assertEqual(self.running.machine.keys_waiting(), 0)
        launcher.gives = True
        status, body = self.running.attest(tkt)
        self.assertEqual(status, 200, "a ticket refused attest.no_token was used up")
        self.assertEqual(self.running.machine.keys_waiting(), 1)

    def test_before_the_models_are_loaded_nothing_is_made_and_the_ticket_stays_unused(self):
        self.running.machine.loaded = False
        tkt = self.ticket()
        status, body = self.running.attest(tkt)
        self.assertEqual((status, body), (503, {"code": "server.not_loaded"}))
        self.assertEqual(self.running.machine.keys_waiting(), 0)
        self.assertEqual(self.running.launcher.asked, [])
        self.running.machine.loaded = True
        status, body = self.running.attest(tkt)
        self.assertEqual(status, 200, "the ticket was marked used by the refusal")

    def test_a_bad_nonce_leaves_the_ticket_unused(self):
        tkt = self.ticket()
        self.assertEqual(self.running.attest(tkt, nonce="short")[0], 400)
        self.assertEqual(self.running.attest(tkt)[0], 200)

    def test_a_jobs_key_whose_ticket_expires_unused_is_destroyed(self):
        self.attested()
        self.assertEqual(self.running.machine.keys_waiting(), 1)
        self.now[0] += 180 + T.GRACE_SECONDS + 1
        self.running.machine.sweep()
        self.assertEqual(self.running.machine.keys_waiting(), 0)


class Transcribe(Base):
    def test_one_track_is_answered_sealed_with_its_seconds(self):
        tkt, public = self.attested()
        status, data, reply = self.send(tkt, public, [("microphone", b"m4a:600")])
        self.assertEqual(status, 200)
        body = opened_reply(data)
        self.assertEqual(body["v"], 1)
        self.assertEqual([(t["source"], t["seconds"]) for t in body["tracks"]], [("microphone", 600.0)])
        self.assertEqual(body["tracks"][0]["segments"][0]["rawLabel"], "speaker_0")
        self.assertEqual(reply.getheader("X-Track-Seconds"), "microphone=600.000")
        self.assertIn("walk=", reply.getheader("X-Server-Parts"))
        float(reply.getheader("X-Server-Seconds"))
        self.assertEqual(self.running.machine.keys_waiting(), 0, "the job's key outlived its one request")

    def test_two_tracks_are_transcribed_one_after_another(self):
        tkt, public = self.attested()
        status, data, reply = self.send(tkt, public, [("microphone", b"m4a:600"), ("system", b"m4a:598.24")], "de")
        self.assertEqual(status, 200)
        self.assertEqual([t["source"] for t in opened_reply(data)["tracks"]], ["microphone", "system"])
        self.assertEqual(reply.getheader("X-Track-Seconds"), "microphone=600.000;system=598.240")
        self.assertEqual(self.running.machine.pipeline.seen, [(600.0, "de"), (598.24, "de")])

    def test_the_reply_lists_the_files_changed_since_loading(self):
        self.running.close()
        self.running = self.make(changed=lambda: [f"/changed/{i}" for i in range(60)])
        tkt, public = self.attested()
        status, data, _ = self.send(tkt, public, [("microphone", b"m4a:10")])
        self.assertEqual(opened_reply(data)["changed_since_loaded"], [f"/changed/{i}" for i in range(50)])

    def assert_refused(self, result, status, code):
        got, data, _ = result
        self.assertEqual((got, json.loads(data)), (status, {"code": code}))
        self.assertEqual(self.running.machine.keys_waiting(), 0, f"{code} left the job's key")
        # The handler writes a refusal before its caller's `finally` clears the part in hand, so /ready read at once can
        # still say busy: it is given up to two seconds to say not busy.
        deadline = time.monotonic() + 2
        while self.running.get_ready()[1]["busy"] and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(self.running.get_ready()[1]["busy"], f"{code} left the machine busy")

    def test_no_job_for_this_ticket(self):
        never_attested = T.b64url(xwing("a job no one attested").public)
        self.assert_refused(self.send(self.ticket(), never_attested, [("microphone", b"m4a:1")]), 403,
                            "transcribe.no_job")

    def test_an_x_job_that_is_not_the_tickets_job_destroys_its_key(self):
        tkt, public = self.attested()
        self.assert_refused(self.send(tkt, public, [("microphone", b"m4a:1")], job="not-the-job"), 403,
                            "transcribe.no_job")

    def test_no_content_length(self):
        tkt, public = self.attested()
        conn = http.client.HTTPConnection("127.0.0.1", self.running.open.server_address[1])
        conn.putrequest("POST", "/transcribe")
        conn.putheader(T.HEADER, tkt)
        conn.putheader("X-Job", job_id(public))
        conn.endheaders()
        reply = conn.getresponse()
        self.assert_refused((reply.status, reply.read(), reply), 411, "transcribe.no_length")

    def test_a_body_over_the_limit_is_refused_before_any_of_it_is_read(self):
        tkt, public = self.attested()
        sock = socket.create_connection(self.running.open.server_address, timeout=10)
        sock.sendall((f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\nX-Job: {job_id(public)}\r\n"
                      f"Content-Length: {9 * 2**20}\r\n\r\n").encode())
        answer = b""                          # no byte of the body was sent: the answer cannot wait for it
        while chunk := sock.recv(4096):
            answer += chunk
        sock.close()
        answer = answer.decode()
        self.assertTrue(answer.startswith("HTTP/1.1 413"), answer)
        self.assertIn('{"code": "transcribe.too_large"}', answer)
        self.assertEqual(self.running.machine.keys_waiting(), 0)

    def test_a_body_that_does_not_open(self):
        tkt, public = self.attested()
        result = self.running.request("POST", "/transcribe", b"x" * 100, {T.HEADER: tkt, "X-Job": job_id(public)})
        self.assert_refused(result, 400, "transcribe.not_opened")

    def test_a_part_of_the_wrong_layout(self):
        for tracks, language in (([("microphone", b"m4a:1"), ("microphone", b"m4a:1")], "en"),
                                 ([("microphone", b"m4a:1")], "xx")):
            tkt, public = self.attested()
            self.assert_refused(self.send(tkt, public, tracks, language), 400, "transcribe.bad_part")
        version_1 = b"\x01" + bytes(32) + b"en\x01\x00" + (3).to_bytes(4, "big") + b"m4a"
        for plain in (version_1, P.build(b"\xff" * 1184 + bytes(32), "en", [("microphone", b"m4a:1")])):
            tkt, public = self.attested()
            body = S.SUITE.encrypt(plain, X.public_key(T.b64url_decode(public)), info=P.REQUEST_INFO)
            self.assert_refused(self.running.request("POST", "/transcribe", body,
                                                     {T.HEADER: tkt, "X-Job": job_id(public)}), 400, "transcribe.bad_part")
        self.assertEqual(self.running.machine.pipeline.seen, [], "a part refused for its layout was transcribed")

    def test_a_mac_key_whose_x25519_half_is_32_zero_bytes_is_refused_before_any_audio_is_decoded(self):
        decoded = []
        machine = self.running.machine
        decode = machine.decode
        machine.decode = lambda data: decoded.append(data) or decode(data)
        tkt, public = self.attested()
        plain = P.build(CLIENT.public[:-32] + bytes(32), "en", [("microphone", b"m4a:10")])
        body = S.SUITE.encrypt(plain, X.public_key(T.b64url_decode(public)), info=P.REQUEST_INFO)
        self.assert_refused(self.running.request("POST", "/transcribe", body,
                                                 {T.HEADER: tkt, "X-Job": job_id(public)}), 400, "transcribe.bad_part")
        self.assertEqual(decoded, [], "a track of a part with a low-order key was decoded")
        self.assertEqual(machine.pipeline.seen, [], "a part with a low-order key was transcribed")

    def test_a_body_sealed_to_another_key_or_under_the_old_info(self):
        for recipient, info in ((xwing("another job's key").public_key(), P.REQUEST_INFO), (None, b"spokenrecord-enclave request v1")):
            tkt, public = self.attested()
            plain = P.build(CLIENT.public, "en", [("microphone", b"m4a:1")])
            body = S.SUITE.encrypt(plain, recipient or X.public_key(T.b64url_decode(public)), info=info)
            self.assert_refused(self.running.request("POST", "/transcribe", body,
                                                     {T.HEADER: tkt, "X-Job": job_id(public)}), 400, "transcribe.not_opened")

    def test_a_track_that_does_not_decode(self):
        tkt, public = self.attested()
        self.assert_refused(self.send(tkt, public, [("microphone", b"m4a:10"), ("system", b"not audio")]), 400,
                            "transcribe.not_audio")

    def test_a_track_over_720_seconds(self):
        tkt, public = self.attested()
        self.assert_refused(self.send(tkt, public, [("microphone", b"m4a:720.5")]), 400, "transcribe.too_long")

    def test_a_track_the_reader_finds_too_long_to_decode(self):
        def longer(data):
            raise S.m4a.TooLong
        self.running.machine.decode = longer
        tkt, public = self.attested()
        self.assert_refused(self.send(tkt, public, [("microphone", b"m4a:1")]), 400, "transcribe.too_long")

    def test_a_transcription_that_fails_is_failed_its_key_gone_busy_cleared_and_nothing_finished(self):
        class Failing:
            def transcribe(self, audio, language, times, state=None):
                raise MemoryError("made up")
        self.running.machine.pipeline = Failing()
        tkt, public = self.attested()
        self.assert_refused(self.send(tkt, public, [("microphone", b"m4a:600")]), 500, "transcribe.failed")
        self.assertEqual(self.running.get_ready()[1]["finished"], [])

    def test_a_finished_ticket_is_listed_with_its_seconds_for_fifteen_minutes(self):
        tkt, public = self.attested()
        self.send(tkt, public, [("microphone", b"m4a:600"), ("system", b"m4a:598.24")])
        tid = json.loads(T.b64url_decode(tkt.split(".")[0]))["tid"]
        self.assertEqual(self.running.get_ready()[1]["finished"], [{"ticket": tid, "seconds": 1198.24}])
        self.now[0] += 15 * 60 - 1
        self.assertEqual(len(self.running.get_ready()[1]["finished"]), 1)
        self.now[0] += 2
        self.assertEqual(self.running.get_ready()[1]["finished"], [])


class Busy(Base):
    def test_busy_from_the_headers_passing_with_the_body_held_back(self):
        tkt, public = self.attested()
        body = seal_part(public, CLIENT, [("microphone", b"m4a:600")])
        sock = socket.create_connection(self.running.open.server_address, timeout=10)
        sock.sendall((f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\nX-Job: {job_id(public)}\r\n"
                      f"Content-Length: {len(body)}\r\n\r\n").encode() + body[:10])
        for _ in range(50):
            if self.running.get_ready()[1]["busy"]:
                break
            time.sleep(0.02)
        self.assertTrue(self.running.get_ready()[1]["busy"], "not busy while the body was held back")
        sock.sendall(body[10:])
        self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 200"))
        sock.close()
        self.assertFalse(self.running.get_ready()[1]["busy"])

    def test_a_second_part_is_busy_and_the_first_reply_is_unchanged(self):
        self.running.close()
        hold = threading.Event()
        self.running = self.make(pipeline=FakePipeline(hold=hold))
        first_tkt, first_public = self.attested()
        second_tkt, second_public = self.attested()
        result = {}
        worker = threading.Thread(target=lambda: result.update(
            first=self.send(first_tkt, first_public, [("microphone", b"m4a:600")])))
        worker.start()
        for _ in range(100):
            if self.running.get_ready()[1]["busy"]:
                break
            time.sleep(0.02)
        status, data, _ = self.send(second_tkt, second_public, [("microphone", b"m4a:600")])
        self.assertEqual((status, json.loads(data)), (503, {"code": "transcribe.busy"}))
        hold.set()
        worker.join(10)
        status, data, _ = result["first"]
        self.assertEqual(status, 200)
        self.assertEqual(opened_reply(data)["tracks"][0]["seconds"], 600.0)
        self.assertEqual(self.running.machine.keys_waiting(), 0, "the busy part's key outlived its refusal")


class Ports(Base):
    def test_ready_is_not_on_the_open_port(self):
        status, data, _ = self.running.request("GET", "/ready")
        self.assertEqual((status, json.loads(data)), (404, {"code": "request.not_found"}))

    def test_ready_holds_its_six_keys_and_nothing_else(self):
        status, body = self.running.get_ready()
        self.assertEqual(status, 200)
        self.assertEqual(body, {"loaded": True, "busy": False, "finished": [], "later": [], "held": [], "failed": []})

    def test_the_ready_port_answers_nothing_else(self):
        for method, path in (("POST", "/attest"), ("POST", "/transcribe"), ("GET", "/")):
            status, data, _ = self.running.request(method, path, b"", port=self.running.ready.server_address[1])
            self.assertEqual((status, json.loads(data)), (404, {"code": "request.not_found"}), path)

    def test_any_other_path_on_the_open_port_is_not_found(self):
        for method, path in (("GET", "/attest"), ("POST", "/"), ("GET", "/metrics")):
            status, data, _ = self.running.request(method, path, b"", {T.HEADER: self.ticket()})
            self.assertEqual((status, json.loads(data)), (404, {"code": "request.not_found"}), path)

    def test_a_method_not_served_and_a_request_line_unread_are_not_found_on_each_port(self):
        for port in (self.running.open.server_address, self.running.ready.server_address):
            for request in (b"TRACE /ready HTTP/1.1\r\nHost: x\r\n\r\n", b"this is not http\r\n\r\n",
                            b"GET /ready HTTP/9.9\r\nHost: x\r\n\r\n"):
                with socket.create_connection(port, timeout=5) as s:
                    s.sendall(request)
                    answer = b""
                    while chunk := s.recv(4096):
                        answer += chunk
                self.assertIn(b'{"code": "request.not_found"}', answer, (port, request))
                self.assertNotIn(b"<html", answer.lower(), (port, request))

    def test_connections_beyond_the_cap_are_closed_at_once(self):
        self.running.close()
        self.running = self.make(cap=2)
        held = [socket.create_connection(self.running.open.server_address, timeout=5) for _ in range(2)]
        time.sleep(0.2)
        extra = socket.create_connection(self.running.open.server_address, timeout=5)
        self.assertEqual(extra.recv(10), b"", "a third connection was served beyond the cap of two")
        for s in held + [extra]:
            s.close()


if __name__ == "__main__":
    unittest.main()
