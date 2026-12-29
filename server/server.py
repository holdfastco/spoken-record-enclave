#!/usr/bin/env python3
"""Spoken Record's transcription server, the one program of the enclave's image, run by Google's Confidential Space
launcher on a confidential machine. It transcribes one part of a recording at a time, each sealed by a Mac to a key
made for that one part, and keeps nothing but the sealed answers that a phone asked to have later, in memory, until the
queue has stored them.

Two ports, each served by its own threads, so that /ready answers while a part is in hand:

  8443  TLS 1.3, open to the internet, for the Macs: POST /attest and POST /transcribe, and nothing else; any other
        request is 404. Every request carries the queue's ticket (tickets.py), checked before anything is made or read.
        At most 16 connections at once, each given 30 seconds for its handshake and headers together, however slowly
        they come, and 300 seconds for its body.
  8081  plain HTTP, which Google's firewall opens to the queue's subnet alone: GET /ready, GET /sealed and
        POST /sealed/stored, and nothing else.

At start the server asks its launcher for a token, the one thing it ever asks of its machine, and reads from it its
Google project and its instance id; it accepts tickets signed by the keys filed under that project alone, and naming
that instance alone. With no token it never loads, answers every request on 8443 503 server.no_identity, and is
deleted by the queue at its start deadline. It makes its TLS key and a self-signed certificate in memory; the key is
loaded from an anonymous file in memory that has no name in any folder, closed before the server listens, and lives
in the process alone. The base64url SHA-256 of that key's public point, 65 bytes uncompressed, is the third nonce of
every token the server answers with, so that a Mac that checks the token knows the connection is the enclave's.

  POST /attest      the ticket; body {"nonce": 43 characters of base64url}. Makes an X-Wing pair for this ticket's
                    job and answers {"token", "public_key", "layouts", "answers"}: the launcher's token of type OIDC,
                    audience spokenrecord-enclave, with three nonces in this order: the caller's, the base64url SHA-256
                    of the job's public key, and the TLS key's; the layouts of a part this image takes, [2, 3]; and the
                    ways it answers one, ["now", "later"]. A job's key whose ticket expires unused is destroyed.
  POST /transcribe  the same ticket, and X-Job, the base64url SHA-256 of the job's public key; the body, at most 8 MiB
                    with its Content-Length given, is enc || ciphertext (parts.py), opened with the job's key, which is
                    then destroyed. The part's one or two tracks are transcribed one after another, each from the
                    diariser's state its own track carried in a part of version 3, and answered sealed to the Mac's key, with, in the clear, X-Track-Seconds, X-Server-Seconds and X-Server-Parts. From the
                    moment its checks pass, before a byte of its body is read, the part is in hand: /ready says busy,
                    and a second part is refused 503 transcribe.busy and the first goes on untouched.
                    With X-Answer: later, the part is opened and every track decoded, then 202 transcribe.in_hand is
                    answered and the connection closed, and only then is it transcribed. Its answer, padded to one
                    size and sealed to the same key, waits in memory for the queue.
  GET  /ready       on 8081: {"loaded", "busy", "finished": [{"ticket", "seconds"}], "later": [ticket], "held": [ticket],
                    "failed": [{"ticket", "code"}]}: each ticket finished in the last 15 minutes with the seconds of
                    its tracks as transcribed; and of the tickets to be answered later, those still worked on, those
                    whose sealed answer waits, and those that failed in the last 15 minutes. Nothing else.
  GET  /sealed      on 8081, with X-Spoken-Record-Ticket-Id: that ticket's sealed answer, which goes on waiting.
  POST /sealed/stored  on 8081, with the same header: the queue has stored that answer, and it is removed.

Every refusal answers {"code": "<its code>"} and nothing else; docs/codes.md lists every code and every log line.
The audio and the words are held in memory alone, and only until the part's answer is sealed; a log line is a code with
times and counts, and an exception is logged by its class and never its text; core files are turned off at start. The
server opens no connection but the launcher's socket. The image's own launch policy, in its labels, lets nothing set its
command, its arguments or its environment from outside, and sends its log out only on the debug image.
"""

import base64
import contextlib
import faulthandler
import hashlib
import http.client
import json
import os
import re
import resource
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import changes
import diariser_state as DS
import m4a
import memory
import parts
import tickets as T
import xwing

# The server's version, logged at start; a release that changes nothing else changes this line, so that two releases
# have two digests.
VERSION = 6
AUDIENCE = "spokenrecord-enclave"
TEE_SOCKET = "/run/container_launcher/teeserver.sock"
OPEN_PORT = 8443
READY_PORT = 8081
MAX_BODY = 8 * 2**20                 # two tracks of 600 seconds at 32 kbit/s, 4.8 MB, and two full states, 6.1 MB sealed
MAX_TRACK_SECONDS = m4a.LONGEST_SECONDS
# A track of 720 seconds takes the decoder about a second of its thread's processor time, and longer by the clock while
# other connections are answered. One that has had DECODE_SECONDS of processor time is refused between two of its frames.
# The process ends, and the machine with it, when DECODE_ENDS_SECONDS pass by the clock and no frame is done, so that a
# machine is never held by one track.
DECODE_SECONDS = 30
DECODE_ENDS_SECONDS = 60
MAX_CONNECTIONS = 16
HEADER_SECONDS = 30
# A part's two tracks of 600 seconds, about 4.8 MB, arrive in 300 seconds at about 130 kbit/s upward. A slow body holds
# the one machine for up to this long; one ticket is one account's one part, which bounds it.
BODY_SECONDS = 300
FINISHED_KEPT_SECONDS = 15 * 60
CHANGED_LISTED = 50
# The ways a part is answered: on its own connection, or later, by way of the queue, when its request says so.
ANSWERS = ("now", "later")
ANSWER_HEADER = "X-Answer"
TICKET_ID_HEADER = "X-Spoken-Record-Ticket-Id"
# Every answer that waits is of one size, so that its length says nothing of what was said: the reply's JSON and spaces
# after it, in bytes. A part of 600 seconds, two tracks of fast speech, makes about 135,000. At most HELD_MOST wait at once.
LATER_BYTES = 262_144
HELD_MOST = 32
ATTEST_BODY_LIMIT = 1024
SUITE = xwing.SUITE
NONCE = re.compile(r"^[A-Za-z0-9_-]{43}$")
HERE = os.path.dirname(os.path.abspath(__file__))
TICKET_KEYS = os.path.join(HERE, "ticket-keys.json")
START = time.monotonic()


def utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log(event, **numbers):
    """A code with times and counts: never a word, a name, an address or a byte of audio."""
    print(json.dumps({"at": utc(), "event": event, **numbers}), flush=True)


# ---- the launcher ------------------------------------------------------------------------------------------------

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Launcher:
    """Confidential Space's launcher, on its local socket: the one thing the server asks of its machine."""

    def token(self, nonces):
        """The launcher's token, or None if it gives none."""
        if not os.path.exists(TEE_SOCKET):
            log("launcher_token_failed", status=0)
            return None
        conn = UnixHTTPConnection(TEE_SOCKET)
        try:
            body = {"audience": AUDIENCE, "token_type": "OIDC"}
            if nonces:
                body["nonces"] = nonces
            conn.request("POST", "/v1/token", body=json.dumps(body), headers={"Content-Type": "application/json"})
            reply = conn.getresponse()
            data = reply.read().decode()
        except OSError as e:
            log("launcher_token_failed", status=0, error=type(e).__name__)
            return None
        finally:
            conn.close()
        if reply.status != 200:
            log("launcher_token_failed", status=reply.status)
            return None
        return data.strip()


def claims(token):
    """A token's claims, unverified: it is the launcher's own answer on the machine's local socket."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def identity(launcher):
    """(project, instance id) from the launcher's token at start, or None."""
    token = launcher.token([])
    if not token:
        return None
    try:
        gce = claims(token)["submods"]["gce"]
        project, instance = str(gce["project_id"]), str(gce["instance_id"])
    except (KeyError, ValueError, IndexError, TypeError):
        return None
    return (project, instance) if project and instance else None


# ---- TLS ---------------------------------------------------------------------------------------------------------

def make_tls_pair():
    """A new ECDSA P-256 key and a self-signed certificate for it, as PEM, and the key's third nonce."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spokenrecord-enclave")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=2))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, tls_nonce(key.public_key())


def tls_nonce(public_key):
    """The base64url SHA-256 of an EC public key's point, 65 bytes uncompressed, as a Mac reads it from the connection."""
    point = public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return T.b64url(hashlib.sha256(point).digest())


def tls_context(pem):
    """A TLS 1.3 context whose key was loaded from an anonymous file in memory, closed once loaded: Python's ssl loads
    a certificate only from a path, and this one has no name in any folder."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    fd = os.memfd_create("tls", os.MFD_CLOEXEC)
    try:
        os.write(fd, pem)
        context.load_cert_chain(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)
    return context


# ---- the pipeline ------------------------------------------------------------------------------------------------

class Pipeline:
    """The image's pipeline, its models loaded once: Parakeet's words with times, Nemotron's turns, and the join."""

    def __init__(self, join, words, diariser):
        """join, the join's module; words and diariser, each (its name, its module, its loaded handle)."""
        self.join = join
        (self.words_model, words_module, words_handle), (self.diariser, diariser_module, diariser_handle) = words, diariser
        self.modules = {self.words_model: words_module, self.diariser: diariser_module}
        self.handles = {self.words_model: words_handle, self.diariser: diariser_handle}

    @classmethod
    def load(cls, name, weights, device):
        sys.path.insert(0, os.path.join(HERE, "pipelines"))
        import importlib
        import join as J
        loaded = []
        for m in J.PIPELINES[name]:
            module = importlib.import_module(m)
            loaded.append((m, module, module.load(weights, device)))
            log("model_loaded", seconds_since_start=round(time.monotonic() - START, 3))
        return cls(J, *loaded)

    def transcribe(self, audio, language, times, state=None):
        """One track, from the diariser's state its part carried for it, or from a fresh state when it carried none:
        {"segments", "voices": "carried" or "fresh", "stateRefused": None or the code of a state handed in and not
        used, "state": the state at the track's end as diariser_state's bytes, or None}. Each model's seconds and the
        join's go into times, by name.

        A state the reader refuses is never handed to the diariser. A state the reader takes and the diariser fails on
        is not used either: the track is diarised again from a fresh state, so that a state nothing on the Mac will
        change does not fail its part at every try. A failure from a fresh state is the part's failure."""
        t = time.monotonic()
        primary = self.modules[self.words_model].run(self.handles[self.words_model], audio, language)
        times[self.words_model] = times.get(self.words_model, 0.0) + time.monotonic() - t
        t = time.monotonic()
        refused, given = None, None
        if state is not None:
            try:
                given = DS.read(state)
            except DS.Refused as r:
                refused = r.code
                log("state_refused", code=r.code)
        module, handle = self.modules[self.diariser], self.handles[self.diariser]
        try:
            diarised = module.run(handle, audio, language, state=given)
        except Exception as e:  # noqa: BLE001 - its class, never its text
            if given is None:
                raise
            refused = "state.failed"
            log("state_refused", code=refused, error=type(e).__name__)
            given = None
            diarised = module.run(handle, audio, language, state=None)
        del given
        times[self.diariser] = times.get(self.diariser, 0.0) + time.monotonic() - t
        t = time.monotonic()
        words = [w for w in primary["words"] if w["word"].strip()]
        segments = self.join.group(self.join.assign(words, diarised["turns"]))
        times["join"] = times.get("join", 0.0) + time.monotonic() - t
        carried = bool(diarised.get("carried")) and refused is None
        return {"segments": segments, "voices": "carried" if carried else "fresh", "stateRefused": refused,
                "state": diarised.get("state")}


@contextlib.contextmanager
def ends_without_progress(seconds):
    """The process ends if this many seconds pass inside with no call of what is yielded, or since the last one. The timer
    is faulthandler's own, one for the process, which needs neither Python's lock nor this thread; what it writes goes
    nowhere. It is cancelled on every way out."""
    nowhere = os.open(os.devnull, os.O_WRONLY)
    set_at = [0.0]

    def going_on():
        # Setting it starts a thread, so it is set again at most once in a sixth of its time.
        now = time.monotonic()
        if now - set_at[0] >= seconds / 6:
            faulthandler.dump_traceback_later(seconds, exit=True, file=nowhere)
            set_at[0] = now

    try:
        faulthandler.dump_traceback_later(seconds, exit=True, file=nowhere)
        set_at[0] = time.monotonic()
        yield going_on
    finally:
        faulthandler.cancel_dump_traceback_later()
        os.close(nowhere)


def decode_m4a(data):
    """A track's audio as 16 kHz mono floats, in memory, or an exception: m4a.TooLong for a track of more than 720
    seconds, any other for one that is not the app's kind of file. m4a.py reads the frames; the AAC decoder, one for the
    track and set by m4a.CONFIGURATION, is given them one at a time, each copied into a packet of the library's own."""
    import av
    import numpy as np
    with ends_without_progress(DECODE_ENDS_SECONDS) as going_on:
        started = time.thread_time()
        frames, start, end = m4a.read(data)
        decoder = av.CodecContext.create("aac", "r")
        decoder.extradata = m4a.CONFIGURATION
        chunks = []
        for given in [*frames, None]:
            if time.thread_time() - started > DECODE_SECONDS:
                raise TimeoutError("the track took too long to decode")
            going_on()
            packet = None
            if given is not None:
                packet = av.Packet(len(given))    # made by its size, so that the library adds the room its reader needs
                packet.update(given)
            for frame in decoder.decode(packet):
                if (frame.samples, frame.sample_rate, frame.layout.nb_channels) != (m4a.FRAME, m4a.RATE, 1):
                    raise ValueError("a frame of another shape")
                chunks.append(frame.to_ndarray().reshape(-1))
        audio = np.concatenate(chunks).astype(np.float32)
        if start + end >= len(audio):
            raise ValueError("no sample is left")
        return audio[start:len(audio) - end]


# ---- the machine's state -----------------------------------------------------------------------------------------

class Machine:
    """One machine: its tickets, its jobs' keys, the part in hand and the parts finished."""

    def __init__(self, tickets, launcher, third_nonce, pipeline=None, decode=decode_m4a, clock=time.time,
                 changed=None):
        self.tickets = tickets            # None when the machine has no identity
        self.launcher = launcher
        self.third_nonce = third_nonce
        self.pipeline = pipeline
        self.decode = decode
        self.clock = clock
        self.changed = changed or (lambda: [])
        self.loaded = False
        self.in_hand = False
        self.pending = {}                 # tid -> (job id, the job's private key, the ticket's exp)
        self.finished = []                # (tid, seconds, when)
        # The tickets to be answered later. From the moment it is taken a ticket is in exactly one of the three.
        self.later = []                   # tids still worked on
        self.held = {}                    # tid -> its sealed answer, until the queue has stored it
        self.failed = []                  # (tid, its code, when)
        self.attests = 0
        self.lock = threading.Lock()

    # The keys of jobs whose ticket expired unused are destroyed.
    def sweep(self):
        now = self.clock()
        with self.lock:
            for tid in [t for t, (_, _, exp) in self.pending.items() if exp + T.GRACE_SECONDS < now]:
                del self.pending[tid]
            self.finished = [f for f in self.finished if f[2] + FINISHED_KEPT_SECONDS >= now]
            self.failed = [f for f in self.failed if f[2] + FINISHED_KEPT_SECONDS >= now]

    def ready(self):
        self.sweep()
        with self.lock:
            return {"loaded": self.loaded, "busy": self.in_hand,
                    "finished": [{"ticket": tid, "seconds": seconds} for tid, seconds, _ in self.finished],
                    "later": list(self.later), "held": list(self.held),
                    "failed": [{"ticket": tid, "code": code} for tid, code, _ in self.failed]}

    def finish(self, tid, seconds, sealed=None):
        """A part is transcribed; with its sealed answer, one to be answered later, which now waits for the queue."""
        now = self.clock()
        with self.lock:
            if sealed is not None:
                self.later.remove(tid)
                self.held[tid] = sealed
            self.finished.append((tid, seconds, now))

    def part_over(self, tid, code):
        """No part is in hand. A ticket still to be answered later has failed, whatever ended its work, by this code, and
        it moves under the same lock, so that a machine that is free lists every ticket it took."""
        now = self.clock()
        with self.lock:
            self.in_hand = False
            failed = tid in self.later
            if failed:
                self.later.remove(tid)
                self.failed.append((tid, code, now))
        if failed:
            log("later_failed", code=code)

    def sealed(self, tid):
        with self.lock:
            return self.held.get(tid)

    def stored(self, tid):
        """Removes a waiting answer at the queue's word; False if none waits for this ticket."""
        with self.lock:
            found = self.held.pop(tid, None) is not None
            held = len(self.held)
        if found:
            log("later_stored", held=held)
        return found

    def keys_waiting(self):
        with self.lock:
            return len(self.pending)


class Refusal(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


# ---- the ports ---------------------------------------------------------------------------------------------------

class CappedServer(ThreadingHTTPServer):
    """A threaded server that takes at most `cap` connections at once and closes any beyond it at once; with a TLS
    context, each connection's handshake is made in its own thread, under the header's time limit."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, machine, cap=None, context=None):
        self.machine = machine
        self.context = context
        self.slots = threading.BoundedSemaphore(cap) if cap else None
        super().__init__(address, handler)

    def get_request(self):
        sock, address = self.socket.accept()
        if self.context is not None:
            sock = self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, address

    def process_request(self, request, client_address):
        if self.slots is not None and not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # A thread that could not be started gives its slot back, or the cap would close the port for good.
            if self.slots is not None:
                self.slots.release()
            self.shutdown_request(request)
            log("request_failed", error=sys.exc_info()[0].__name__)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self.slots is not None:
                self.slots.release()

    def handle_error(self, request, client_address):
        # A connection that failed, a handshake or a time limit: its class alone, never its text or the address.
        log("request_failed", error=sys.exc_info()[0].__name__ if sys.exc_info()[0] else "unknown")


class Quiet(BaseHTTPRequestHandler):
    """What both ports share: one deadline for a connection's handshake, request line and headers together, which a
    timer keeps however slowly they are sent, and every answer, an error of HTTP's own included, as {"code"}."""

    server_version = "sr-enclave"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = HEADER_SECONDS          # each read's limit, under the deadline below
    header_seconds = HEADER_SECONDS   # the deadline for the handshake and the headers together

    def log_message(self, *args):  # the standard log names the client's address; nothing is logged here
        pass

    def setup(self):
        self.headers_in = threading.Event()
        self.deadline = threading.Timer(self.header_seconds, self.too_slow)
        self.deadline.daemon = True
        self.deadline.start()
        # Python calls finish only once setup has finished: a handshake that fails, or anything else here, cancels the
        # timer itself, so that a timer lives only with a connection that holds a slot.
        try:
            super().setup()
            if isinstance(self.connection, ssl.SSLSocket):
                self.connection.do_handshake()
        except BaseException:
            self.deadline.cancel()
            raise

    def too_slow(self):
        """At the deadline, a connection whose headers are not all in is closed."""
        if not self.headers_in.is_set():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def parse_request(self):
        read = super().parse_request()
        self.headers_in.set()
        self.deadline.cancel()
        return read

    def finish(self):
        self.deadline.cancel()
        super().finish()

    def send_error(self, code, message=None, explain=None):
        """HTTP's own errors, a method not served, a request line or a header that cannot be read, are answered as any
        request not served is: 404 {"code": "request.not_found"}."""
        self.refuse(404, "request.not_found")

    def send(self, status, body=b"", content_type="application/json", headers=None):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, code):
        self.send(status, json.dumps({"code": code}).encode())


class OpenHandler(Quiet):
    """Port 8443, the Macs'."""

    def route(self):
        machine = self.server.machine
        if machine.tickets is None:
            return self.refuse(503, "server.no_identity")
        if self.command == "POST" and self.path == "/attest":
            return self.attest()
        if self.command == "POST" and self.path == "/transcribe":
            return self.transcribe()
        return self.refuse(404, "request.not_found")

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = route

    def read_body(self, length):
        """The body, read within BODY_SECONDS of its first byte being asked for, whatever pace it is sent at."""
        deadline = time.monotonic() + BODY_SECONDS
        chunks, left = [], length
        while left:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the body took too long")
            self.connection.settimeout(remaining)
            chunk = self.rfile.read1(min(left, 1 << 16))
            if not chunk:
                raise ConnectionError("the body ended early")
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)

    def attest(self):
        machine = self.server.machine
        try:
            payload = machine.tickets.check(self.headers.get(T.HEADER), "attest", mark=False)
        except T.Refused as r:
            log("attest_refused", code=r.code)
            return self.refuse(r.status, r.code)
        if not machine.loaded:
            log("attest_refused", code="server.not_loaded")
            return self.refuse(503, "server.not_loaded")
        length = self.headers.get("Content-Length", "")
        try:
            if not length.isdigit() or int(length) > ATTEST_BODY_LIMIT:
                raise ValueError("no body of a nonce's size")
            nonce = json.loads(self.read_body(int(length)) or b"{}").get("nonce", "")
            if not isinstance(nonce, str) or not NONCE.match(nonce):
                raise ValueError("not 43 characters of base64url")
        except (ValueError, AttributeError, UnicodeDecodeError):
            log("attest_refused", code="attest.bad_nonce")
            return self.refuse(400, "attest.bad_nonce")
        private, public = xwing.generate()
        job = T.b64url(hashlib.sha256(public).digest())
        token = machine.launcher.token([nonce, job, machine.third_nonce])
        if not token:
            del private
            log("attest_refused", code="attest.no_token")
            return self.refuse(503, "attest.no_token")
        # The ticket is marked as having attested once the token is had and the job's key is kept, under the lock, so
        # that of two requests with one ticket at once only one keeps a key, and no refusal leaves the ticket used.
        with machine.lock:
            if not machine.tickets.mark(payload, "attest"):
                del private
                used = True
            else:
                used = False
                machine.pending[payload["tid"]] = (job, private, payload["exp"])
                machine.attests += 1
                attests = machine.attests
        if used:
            log("attest_refused", code="ticket.used")
            return self.refuse(409, "ticket.used")
        log("attested", attests=attests)
        return self.send(200, json.dumps({"token": token, "public_key": T.b64url(public),
                                          "layouts": list(parts.VERSIONS), "answers": list(ANSWERS)}).encode())

    def transcribe(self):
        machine = self.server.machine
        try:
            payload = machine.tickets.check(self.headers.get(T.HEADER), "transcribe", mark=False)
        except T.Refused as r:
            log("transcribe_refused", code=r.code)
            return self.refuse(r.status, r.code)
        tid = payload["tid"]
        later = self.headers.get(ANSWER_HEADER) == "later"
        private = None
        try:
            with machine.lock:
                job = machine.pending.pop(tid, None)
                if job is None:
                    raise Refusal(403, "transcribe.no_job")
                job_id, private, _ = job
                if self.headers.get("X-Job", "") != job_id:
                    raise Refusal(403, "transcribe.no_job")
                if machine.in_hand:
                    raise Refusal(503, "transcribe.busy")
                length = self.headers.get("Content-Length")
                if length is None or not length.isdigit():
                    raise Refusal(411, "transcribe.no_length")
                if int(length) > MAX_BODY:
                    raise Refusal(413, "transcribe.too_large")
                if later and len(machine.held) >= HELD_MOST:
                    raise Refusal(503, "later.full")
                if later and tid in machine.held:       # an answer that waits is never written over
                    raise Refusal(409, "ticket.used")
                if not machine.tickets.mark(payload, "transcribe"):
                    raise Refusal(409, "ticket.used")
                machine.in_hand = True
        except Refusal as r:
            del private   # a refusal after the job is found destroys the job's key
            log("transcribe_refused", code=r.code)
            return self.refuse(r.status, r.code)
        failure = None
        try:
            failure = self.transcribe_in_hand(machine, tid, private, int(length), later)
        finally:
            machine.part_over(tid, failure or "transcribe.failed")

    def in_hand_later(self, machine, tid):
        """Tells the phone that the machine has its part, and ends the connection as every answer's is ended. A phone that
        has gone changes nothing: the ticket is listed, and the part is transcribed."""
        with machine.lock:
            machine.later.append(tid)
            held = len(machine.held)
        log("later_taken", held=held)
        try:
            self.send(202, json.dumps({"code": "transcribe.in_hand"}).encode())
        except OSError as e:
            log("request_failed", error=type(e).__name__)
        self.rfile.close()                              # it holds the connection open for as long as it is open itself
        self.server.shutdown_request(self.request)

    def transcribe_in_hand(self, machine, tid, private, length, later):
        """Answers the part. One to be answered later has its 202 once its tracks are decoded, and from then on nothing is
        written to the connection. Returns the code of a later answer's failure where it has one of its own, or None."""
        times, taken = {}, False
        try:
            sealed = self.read_body(length)
        except (OSError, TimeoutError) as e:
            del private
            log("request_failed", error=type(e).__name__)
            return None
        body_read = time.monotonic()
        try:
            t = time.monotonic()
            try:
                plain = SUITE.decrypt(sealed, private, info=parts.REQUEST_INFO)
            except Exception:  # noqa: BLE001 - any failure to open is the one refusal
                raise Refusal(400, "transcribe.not_opened") from None
            finally:
                del private, sealed   # the job's key opens one request and no second
            try:
                layout, client, language, tracks = parts.parse(plain)
            except parts.BadPart:
                raise Refusal(400, "transcribe.bad_part") from None
            del plain
            if later and any(track.ask for track in tracks):        # an answer that waits holds words alone
                raise Refusal(400, "transcribe.later_with_state")
            times["open"] = time.monotonic() - t
            t = time.monotonic()
            decoded = []
            for track in tracks:
                try:
                    audio = machine.decode(track.audio)
                except m4a.TooLong:
                    raise Refusal(400, "transcribe.too_long") from None
                except Exception:  # noqa: BLE001 - a track that does not decode, whatever the decoder raised
                    raise Refusal(400, "transcribe.not_audio") from None
                seconds = len(audio) / 16000
                if seconds > MAX_TRACK_SECONDS:
                    raise Refusal(400, "transcribe.too_long")
                decoded.append((track.source, audio, seconds, track.state, track.ask))
            del tracks
            times["decode"] = time.monotonic() - t
            if later:
                taken = True
                self.in_hand_later(machine, tid)
            out_tracks, counts = [], {"states_carried": 0, "states_refused": 0, "states_out": 0}
            # Each track's state goes to that track's diarisation alone; a part of version 2 carries none, and what
            # the diariser hands out for it is dropped.
            for source, audio, seconds, state, ask in decoded:
                result = machine.pipeline.transcribe(audio, language, times, state=state)
                out = {"source": source, "seconds": round(seconds, 3), "segments": result["segments"]}
                if layout == 3:
                    handed = result["state"] if ask else None
                    if ask and handed is None:
                        log("state_not_written")
                    out.update({"voices": result["voices"], "stateRefused": result["stateRefused"],
                                "state": None if handed is None else T.b64url(handed)})
                    counts["states_carried"] += result["voices"] == "carried"
                    counts["states_refused"] += result["stateRefused"] is not None
                    counts["states_out"] += handed is not None
                del result
                out_tracks.append(out)
            del decoded
            t = time.monotonic()
            changed = machine.changed()[:CHANGED_LISTED]
            times["walk"] = time.monotonic() - t
            t = time.monotonic()
            plain = json.dumps({"v": 1 if layout == 2 else 2, "tracks": out_tracks, "changed_since_loaded": changed},
                               ensure_ascii=False).encode()
            if later:
                if len(plain) > LATER_BYTES:
                    return "later.too_large"
                plain = plain.ljust(LATER_BYTES)
            reply = SUITE.encrypt(plain, client, info=parts.REPLY_INFO)
            del plain
            times["seal"] = time.monotonic() - t
        except Refusal as r:
            log("transcribe_refused", code=r.code)
            return self.refuse(r.status, r.code)
        except Exception as e:  # noqa: BLE001 - its class, never its text, which could hold content
            log("request_failed", error=type(e).__name__)
            return None if taken else self.refuse(500, "transcribe.failed")
        ready = time.monotonic()
        total = sum(t["seconds"] for t in out_tracks)
        machine.finish(tid, round(total, 3), reply if later else None)
        log("transcribed", tracks=len(out_tracks), track_seconds=[t["seconds"] for t in out_tracks],
            seconds=round(ready - body_read, 3), changed_since_loaded=len(changed), layout=layout, **counts)
        if later:
            return None
        headers = {"X-Track-Seconds": parts.track_seconds_header(out_tracks),
                   "X-Server-Seconds": f"{ready - body_read:.3f}",
                   "X-Server-Parts": ";".join(f"{k}={v:.3f}" for k, v in times.items())}
        del out_tracks
        return self.send(200, reply, "application/octet-stream", headers)


class ReadyHandler(Quiet):
    """Port 8081, the queue's."""

    def route(self):
        machine = self.server.machine
        if self.command == "GET" and self.path == "/ready":
            return self.send(200, json.dumps(machine.ready()).encode())
        tid = self.headers.get(TICKET_ID_HEADER, "")
        if self.command == "GET" and self.path == "/sealed":
            sealed = machine.sealed(tid)
            if sealed is None:
                return self.refuse(404, "later.not_held")
            return self.send(200, sealed, "application/octet-stream")
        if self.command == "POST" and self.path == "/sealed/stored":
            return self.send(200, b"{}") if machine.stored(tid) else self.refuse(404, "later.not_held")
        return self.refuse(404, "request.not_found")

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = route


# ---- the program -------------------------------------------------------------------------------------------------

PEAKS = memory.Peaks()


def watch(machine):
    """Each second, the memory figures and the sweep of expired jobs' keys; each minute, a line of the figures."""
    while True:
        PEAKS.sample()
        machine.sweep()
        if PEAKS.samples % 60 == 1:
            r = PEAKS.report()
            log("memory", **{f"peak_{k}": v for k, v in r["peak"].items()},
                **{f"now_{k}": v for k, v in r["last"].items()}, folder_size_mib=r["folder_size_mib"])
        time.sleep(1)


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    log("process_started", version=VERSION)
    launcher = Launcher()
    ident = identity(launcher)
    tickets = None
    if ident is None:
        log("no_identity")
    else:
        project, instance = ident
        with open(TICKET_KEYS, encoding="utf-8") as f:
            tickets = T.Tickets(T.load_keys(f.read(), project), instance)
        log("identity_read")
    pem, third = make_tls_pair()
    context = tls_context(pem)
    del pem
    log("tls_ready")
    started_wall = time.time()
    machine = Machine(tickets, launcher, third)
    threading.Thread(target=watch, args=(machine,), daemon=True).start()
    serve(CappedServer(("0.0.0.0", OPEN_PORT), OpenHandler, machine, cap=MAX_CONNECTIONS, context=context))
    serve(CappedServer(("0.0.0.0", READY_PORT), ReadyHandler, machine))
    if tickets is not None:
        machine.pipeline = Pipeline.load(os.environ["SR_PIPELINE"], os.environ.get("SR_WEIGHTS", "/weights"),
                                    os.environ.get("SR_DEVICE", "cpu"))
        loaded_wall = time.time()
        machine.changed = lambda: changes.changed(loaded_wall)
        machine.loaded = True
        log("ready", seconds_since_start=round(time.monotonic() - START, 3),
            changed_while_loading=len(changes.changed(started_wall)))
    threading.Event().wait()


if __name__ == "__main__":
    main()
