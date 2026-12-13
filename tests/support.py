"""What the tests share: keys derived from fixed labels, tickets, a stand-in launcher, pipeline and decoder, and a
server on two ephemeral ports, plain HTTP on both unless a TLS context is given. The models, the audio decoder and the
launcher are stood in for; the tickets, the sealing and the server's own logic are the real ones."""

import base64
import hashlib
import http.client
import json
import os
import sys
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "server"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

import parts as P  # noqa: E402
import server as S  # noqa: E402
import tickets as T  # noqa: E402
import xwing as X  # noqa: E402

PROJECT = "a-made-up-project"
INSTANCE = "1234567890123456789"


def seed(label):
    return hashlib.sha256(label.encode()).digest()


def ed25519(label):
    return Ed25519PrivateKey.from_private_bytes(seed(label))


class XWingKey:
    """An X-Wing pair as the tests hold it: the private key, and its public key's 1,216 bytes in .public."""

    def __init__(self, private, public):
        self.private, self.public = private, public

    def public_key(self):
        return X.public_key(self.public)


def xwing(label):
    """The X-Wing key whose 32-byte seed is the label's SHA-256, expanded as X-Wing's specification expands a seed:
    SHAKE-256 to 96 bytes, the first 64 the ML-KEM-768 seed and the last 32 the X25519 private key. CryptoKit's
    XWingMLKEM768X25519.PrivateKey(seedRepresentation:) makes the same key from the same 32 bytes, which
    tests/test_xwing.py checks against keys CryptoKit made."""
    expanded = hashlib.shake_256(seed(label)).digest(96)
    return XWingKey(*X.from_parts(MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
                                  X25519PrivateKey.from_private_bytes(expanded[64:])))


def raw(public_key):
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


QUEUE_KEY = ed25519("the queue's made-up ticket key")
OTHER_KEY = ed25519("another made-up key")
QUEUE_RAW = raw(QUEUE_KEY.public_key())
QUEUE_KID = T.key_id(QUEUE_RAW)


def keys_file(project=PROJECT, entries=None):
    entries = entries if entries is not None else [{"kid": QUEUE_KID, "key": base64.b64encode(QUEUE_RAW).decode()}]
    return json.dumps({project: entries})


def ticket(key=QUEUE_KEY, kid=None, machine=INSTANCE, exp=None, tid=None, payload=None, now=None):
    now = time.time() if now is None else now
    body = payload if payload is not None else {
        "v": 1, "kid": kid or QUEUE_KID, "tid": tid or str(uuid.uuid4()), "machine": machine,
        "rec": str(uuid.uuid4()), "part": 1, "exp": int(now + 180) if exp is None else exp}
    data = json.dumps(body).encode()
    return T.b64url(data) + "." + T.b64url(key.sign(data))


class FakeLauncher:
    """Answers a token whose claims hold the nonces it was asked for, or none."""

    def __init__(self, gives=True):
        self.gives = gives
        self.asked = []

    def token(self, nonces):
        self.asked.append(list(nonces))
        if not self.gives:
            return None
        claims = {"aud": S.AUDIENCE, "eat_nonce": nonces,
                  "submods": {"gce": {"project_id": PROJECT, "instance_id": INSTANCE}}}
        return "e30." + T.b64url(json.dumps(claims).encode()) + ".c2ln"


class Audio:
    """A decoded track of so many seconds, without the samples."""

    def __init__(self, seconds):
        self.seconds = seconds

    def __len__(self):
        return int(round(self.seconds * 16000))


def fake_decode(data):
    """b"m4a:<seconds>" decodes to that many seconds; anything else does not decode."""
    if not data.startswith(b"m4a:"):
        raise ValueError("not audio")
    return Audio(float(data[4:].decode()))


class FakePipeline:
    def __init__(self, hold=None):
        self.hold = hold          # a threading.Event the test sets to let a transcription finish
        self.seen = []

    def transcribe(self, audio, language, times):
        self.seen.append((audio.seconds, language))
        if self.hold is not None:
            self.hold.wait(10)
        times["parakeet"] = times.get("parakeet", 0.0) + 0.001
        return [{"start": 0.0, "end": 1.0, "text": "made-up words", "rawLabel": "speaker_0"}]


class Running:
    """A machine and its two ports on 127.0.0.1, stopped by close()."""

    def __init__(self, identity=True, loaded=True, pipeline=None, clock=time.time, context=None, changed=None,
                 launcher=None, cap=S.MAX_CONNECTIONS):
        self.launcher = launcher or FakeLauncher()
        tickets = T.Tickets(T.load_keys(keys_file(), PROJECT), INSTANCE, clock=clock) if identity else None
        self.third = "a-made-up-third-nonce-of-forty-three-chars"
        self.machine = S.Machine(tickets, self.launcher, self.third, pipeline=pipeline or FakePipeline(),
                                 decode=fake_decode, clock=clock, changed=changed)
        self.machine.loaded = loaded
        self.open = S.CappedServer(("127.0.0.1", 0), S.OpenHandler, self.machine, cap=cap, context=context)
        self.ready = S.CappedServer(("127.0.0.1", 0), S.ReadyHandler, self.machine)
        for server in (self.open, self.ready):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def close(self):
        for server in (self.open, self.ready):
            server.shutdown()
            server.server_close()

    def request(self, method, path, body=b"", headers=None, port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.open.server_address[1], timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        return reply.status, data, reply

    def attest(self, tkt, nonce="n" * 43):
        status, data, _ = self.request("POST", "/attest", json.dumps({"nonce": nonce}).encode(),
                                       {T.HEADER: tkt, "Content-Type": "application/json"} if tkt else {})
        return status, json.loads(data)

    def get_ready(self):
        status, data, _ = self.request("GET", "/ready", port=self.ready.server_address[1])
        return status, json.loads(data)


def seal_part(job_public_b64url, client_key, tracks, language="en"):
    """The body a Mac sends: the part's plaintext sealed to the job's key."""
    recipient = X.public_key(T.b64url_decode(job_public_b64url))
    plain = P.build(client_key.public, language, tracks)
    return S.SUITE.encrypt(plain, recipient, info=P.REQUEST_INFO)


def job_id(public_b64url):
    return T.b64url(hashlib.sha256(T.b64url_decode(public_b64url)).digest())
