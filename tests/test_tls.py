"""The server's TLS: the third nonce of every token is the hash of the key the connection shows, a Mac reading it as
Apple's Security framework gives it, 65 bytes uncompressed; TLS 1.3 alone; and, on Linux, the key loaded from an
anonymous file in memory that leaves nothing in any folder. The time limits on a request's headers and body.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import os
import socket
import ssl
import tempfile
import threading
import time
import unittest

from cryptography import x509

from support import Running, S, T, ticket


def context_from_file(pem):
    """The Mac has no memfd_create: the tests of everything but the file in memory load the pair from a file."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as f:
        f.write(pem)
    try:
        context.load_cert_chain(f.name)
    finally:
        os.unlink(f.name)
    return context


def client_context(maximum=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    if maximum:
        c.maximum_version = maximum
    return c


class TheThirdNonce(unittest.TestCase):
    def setUp(self):
        pem, self.third = S.make_tls_pair()
        self.running = Running(context=context_from_file(pem))
        self.running.machine.third_nonce = self.third

    def tearDown(self):
        self.running.close()

    def test_the_tokens_third_nonce_is_the_hash_of_the_key_the_connection_showed(self):
        with socket.create_connection(self.running.open.server_address, timeout=10) as raw:
            with client_context().wrap_socket(raw) as tls:
                shown = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True)).public_key()
                self.assertEqual(tls.version(), "TLSv1.3")
                body = b'{"nonce": "' + b"N" * 43 + b'"}'
                tls.sendall((f"POST /attest HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {ticket()}\r\n"
                             f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
                answer = tls.recv(65536)
        self.assertTrue(answer.startswith(b"HTTP/1.1 200"), answer[:80])
        self.assertEqual(S.tls_nonce(shown), self.third)
        self.assertEqual(self.running.launcher.asked[-1][2], self.third)
        self.assertEqual(len(T.b64url_decode(self.third)), 32)

    def test_failed_handshakes_leave_no_timer_behind(self):
        timers = lambda: [t for t in threading.enumerate() if isinstance(t, threading.Timer) and t.is_alive()]
        before = len(timers())
        for _ in range(40):
            with socket.create_connection(self.running.open.server_address, timeout=5) as raw:
                raw.sendall(b"GET /attest HTTP/1.1\r\nHost: x\r\n\r\n")   # not TLS: the handshake fails
                raw.settimeout(5)
                try:
                    raw.recv(100)
                except OSError:
                    pass
        for _ in range(50):
            if len(timers()) <= before:
                break
            time.sleep(0.05)
        self.assertLessEqual(len(timers()), before, "failed handshakes left their deadlines' threads alive")

    def test_a_thread_that_cannot_start_gives_its_slot_back(self):
        server = self.running.open
        original = threading.Thread.start
        calls = []

        def refuse(thread):
            calls.append(thread)
            raise RuntimeError("can't start new thread")
        threading.Thread.start = refuse
        try:
            for _ in range(S.MAX_CONNECTIONS + 2):
                a, b = socket.socketpair()
                server.process_request(a, ("127.0.0.1", 0))
                b.close()
        finally:
            threading.Thread.start = original
        self.assertEqual(len(calls), S.MAX_CONNECTIONS + 2)
        self.assertTrue(server.slots.acquire(blocking=False), "a thread that could not start kept its slot")
        server.slots.release()

    def test_tls_below_1_3_is_refused(self):
        with socket.create_connection(self.running.open.server_address, timeout=10) as raw:
            with self.assertRaises(ssl.SSLError):
                client_context(maximum=ssl.TLSVersion.TLSv1_2).wrap_socket(raw)


@unittest.skipUnless(hasattr(os, "memfd_create"), "the key's file in memory is Linux's; it runs in the workflow")
class TheKeyInMemory(unittest.TestCase):
    def test_the_pair_loads_from_memory_and_leaves_no_file(self):
        before = set(os.listdir(tempfile.gettempdir()))
        pem, _ = S.make_tls_pair()
        context = S.tls_context(pem)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(set(os.listdir(tempfile.gettempdir())), before)
        self.assertEqual([target for target in open_files() if target.startswith("/memfd:tls")], [])


def open_files():
    """What each of this process's open descriptors names. The listing of /proc/self/fd holds the listing's own
    descriptor, closed once it is read, so a descriptor gone before it is read is passed over."""
    targets = []
    for fd in os.listdir("/proc/self/fd"):
        try:
            targets.append(os.readlink(f"/proc/self/fd/{fd}"))
        except FileNotFoundError:
            continue
    return targets


class TheTimeLimits(unittest.TestCase):
    def with_deadline(self, seconds):
        old = S.Quiet.header_seconds
        S.Quiet.header_seconds = seconds
        self.addCleanup(setattr, S.Quiet, "header_seconds", old)

    def test_a_connection_that_sends_no_headers_is_closed_at_the_deadline(self):
        self.with_deadline(0.5)
        running = Running()
        self.addCleanup(running.close)
        with socket.create_connection(running.open.server_address, timeout=5) as s:
            s.sendall(b"POST /attest HTTP/1.1\r\n")
            started = time.monotonic()
            self.assertEqual(s.recv(100), b"")
            self.assertLess(time.monotonic() - started, 4)

    def test_headers_dripped_a_byte_at_a_time_are_closed_at_the_deadline_on_each_port(self):
        self.with_deadline(0.5)
        running = Running()
        self.addCleanup(running.close)
        for port in (running.open.server_address, running.ready.server_address):
            with socket.create_connection(port, timeout=5) as s:
                started = time.monotonic()
                closed = False
                for byte in b"GET /ready HTTP/1.1\r\nHost: x\r\nX-Slow: " + b"a" * 100:
                    try:
                        s.sendall(bytes([byte]))
                    except OSError:
                        closed = True
                        break
                    time.sleep(0.1)
                    if time.monotonic() - started > 3:
                        break
                if not closed:
                    s.settimeout(2)
                    try:
                        closed = s.recv(100) == b""
                    except OSError:
                        closed = True
                self.assertTrue(closed, f"a dripping connection to {port} was still open after three seconds")
                self.assertLess(time.monotonic() - started, 3.5)

    def test_a_body_sent_too_slowly_is_dropped_and_the_machine_freed(self):
        old = S.BODY_SECONDS
        S.BODY_SECONDS = 0.5
        running = Running()
        try:
            from support import job_id
            tkt = ticket()
            status, body = running.attest(tkt)
            with socket.create_connection(running.open.server_address, timeout=5) as s:
                s.sendall((f"POST /transcribe HTTP/1.1\r\nHost: x\r\n{T.HEADER}: {tkt}\r\n"
                           f"X-Job: {job_id(body['public_key'])}\r\nContent-Length: 1000\r\n\r\n").encode() + b"x")
                self.assertEqual(s.recv(100), b"")
            self.assertFalse(running.get_ready()[1]["busy"])
            self.assertEqual(running.machine.keys_waiting(), 0)
        finally:
            S.BODY_SECONDS = old
            running.close()


if __name__ == "__main__":
    unittest.main()
