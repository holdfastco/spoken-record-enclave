"""Writes docs/fixtures/, the messages a Mac's code is held to, each made by this repository's own code with keys derived
from fixed test labels, so that no private key is written and none is anyone's: a fixture names each key it needs by its
label, and the SHA-256 of the label's UTF-8 is the key's raw 32 bytes, or, for the X-Wing keys of a job and a Mac, its
32-byte seed, expanded as X-Wing's specification says (support.xwing):

    ticket.json               a ticket and the public key that signs it
    request-one-track.json    a part of one track sealed to a job's key, with the keys that open it
    request-two-tracks.json   a part of two tracks, the same
    request-states.json       a part of the layout of version 3: two tracks, a state for the microphone's and none for
                              the system audio's, each asked back, the same
    reply.json                a reply sealed to a Mac's key, with the key that opens it
    reply-states.json         a reply of "v": 2, the microphone's track carried with a state and the system audio's
                              fresh with its state refused, the same
    token-claims.json         a token's claims as the launcher gives them, with the three nonces in their order

docs/fixtures/request-cryptokit.json, a part sealed by Apple's CryptoKit, is written by tests/cryptokit/fixtures.swift on
a Mac and not here.

A sealed message holds a fresh ephemeral key, so each run writes new bytes: the fixtures are made once and committed,
and tests/test_fixtures.py opens them. The tracks and the states are invented bytes, not audio and not a state the
reader takes. Named on the command line, only those fixtures are written, so that a new fixture leaves the committed
ones' bytes as they are:

    PYTHONDONTWRITEBYTECODE=1 python3 tests/make_fixtures.py [request-states.json reply-states.json]
"""

import base64
import hashlib
import json
import os
import sys

from support import ROOT, P, S, T, ed25519, raw, xwing

OUT = os.path.join(ROOT, "docs", "fixtures")
TICKET_LABEL = "fixtures: the queue's ticket key"
JOB_LABEL = "fixtures: a job's key"
CLIENT_LABEL = "fixtures: a Mac's key"
TICKET_KEY = ed25519(TICKET_LABEL)
JOB = xwing(JOB_LABEL)
CLIENT = xwing(CLIENT_LABEL)
TRACKS = {"microphone": b"invented bytes standing for the microphone's track",
          "system": b"invented bytes standing for the system audio's track"}
STATES = {"microphone": b"invented bytes standing for the diariser's state the microphone's track's previous part left",
          "system": None}


def b64(data):
    return base64.b64encode(data).decode()


ONLY = set(sys.argv[1:])


def write(name, value):
    if ONLY and name not in ONLY:
        return
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(value, f, indent=2)
        f.write("\n")


def main():
    os.makedirs(OUT, exist_ok=True)
    payload = {"v": 1, "kid": T.key_id(raw(TICKET_KEY.public_key())), "tid": "6f1c2a3e-8b4d-4e5f-9a6b-7c8d9e0f1a2b",
               "machine": "1234567890123456789", "rec": "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9", "part": 3,
               "exp": 1796000000}
    data = json.dumps(payload, separators=(",", ":")).encode()
    write("ticket.json", {"keyLabel": TICKET_LABEL, "publicKey": b64(raw(TICKET_KEY.public_key())), "keyId": payload["kid"], "payload": payload,
                          "ticket": T.b64url(data) + "." + T.b64url(TICKET_KEY.sign(data))})
    for name, sources in (("request-one-track.json", ["microphone"]), ("request-two-tracks.json", ["microphone", "system"])):
        tracks = [(s, TRACKS[s]) for s in sources]
        plain = P.build(CLIENT.public, "en", tracks)
        sealed = S.SUITE.encrypt(plain, JOB.public_key(), info=P.REQUEST_INFO)
        write(name, {"info": P.REQUEST_INFO.decode(), "jobKeyLabel": JOB_LABEL,
                     "jobPublicKey": b64(JOB.public), "clientKeyLabel": CLIENT_LABEL, "clientPublicKey": b64(CLIENT.public),
                     "language": "en", "tracks": [{"source": s, "bytes": b64(d)} for s, d in tracks],
                     "plaintext": b64(plain), "sealed": b64(sealed)})
    tracks = [(s, TRACKS[s], STATES[s], True) for s in ("microphone", "system")]
    plain = P.build(CLIENT.public, "en", tracks, 3)
    sealed = S.SUITE.encrypt(plain, JOB.public_key(), info=P.REQUEST_INFO)
    write("request-states.json", {"info": P.REQUEST_INFO.decode(), "version": 3, "jobKeyLabel": JOB_LABEL,
                                  "jobPublicKey": b64(JOB.public), "clientKeyLabel": CLIENT_LABEL,
                                  "clientPublicKey": b64(CLIENT.public), "language": "en",
                                  "tracks": [{"source": s, "bytes": b64(d), "state": None if st is None else b64(st),
                                              "askBack": ask} for s, d, st, ask in tracks],
                                  "plaintext": b64(plain), "sealed": b64(sealed)})
    reply = {"v": 2, "tracks": [
        {"source": "microphone", "seconds": 600.0, "segments": [
            {"start": 0.32, "end": 2.88, "text": "Invented words for the fixture.", "rawLabel": "speaker_0"}],
         "voices": "carried", "stateRefused": None,
         "state": T.b64url(b"invented bytes standing for the state at the microphone's track's end")},
        {"source": "system", "seconds": 600.0, "segments": [
            {"start": 3.04, "end": 5.6, "text": "More invented words.", "rawLabel": "speaker_1"}],
         "voices": "fresh", "stateRefused": "state.bad_version", "state": None}],
        "changed_since_loaded": []}
    plain = json.dumps(reply).encode()
    write("reply-states.json", {"info": P.REPLY_INFO.decode(), "clientKeyLabel": CLIENT_LABEL, "clientPublicKey": b64(CLIENT.public),
                                "plaintext": reply, "sealed": b64(S.SUITE.encrypt(plain, CLIENT.public_key(), info=P.REPLY_INFO))})
    reply = {"v": 1, "tracks": [{"source": "microphone", "seconds": 600.0, "segments": [
        {"start": 0.32, "end": 2.88, "text": "Invented words for the fixture.", "rawLabel": "speaker_0"}]}],
        "changed_since_loaded": []}
    plain = json.dumps(reply).encode()
    write("reply.json", {"info": P.REPLY_INFO.decode(), "clientKeyLabel": CLIENT_LABEL, "clientPublicKey": b64(CLIENT.public),
                         "plaintext": reply, "sealed": b64(S.SUITE.encrypt(plain, CLIENT.public_key(), info=P.REPLY_INFO))})
    job_hash = T.b64url(hashlib.sha256(JOB.public).digest())
    write("token-claims.json", {
        "note": "the claims of a token as Confidential Space's launcher gives them, invented values; a Mac checks the "
                "token's signature against Google's keys first, then these",
        "claims": {"aud": S.AUDIENCE, "iss": "https://confidentialcomputing.googleapis.com",
                   "eat_nonce": [T.b64url(hashlib.sha256(b"fixtures: a Mac's nonce").digest()), job_hash,
                                 T.b64url(hashlib.sha256(b"fixtures: a TLS key's point").digest())],
                   "hwmodel": "GCP_INTEL_TDX", "swname": "CONFIDENTIAL_SPACE", "swversion": ["250301"],
                   "dbgstat": "disabled-since-boot", "secboot": True,
                   "submods": {"container": {"image_digest": "sha256:" + "0" * 64, "cmd_override": None, "env_override": None},
                               "gce": {"project_id": "a-made-up-project", "instance_id": "1234567890123456789",
                                       "instance_name": "sr-enclave-0a1b2c3d", "zone": "us-west1-a"},
                               "confidential_space": {"support_attributes": ["STABLE"]}}},
        "nonceOrder": ["the Mac's nonce", "the base64url SHA-256 of the job's raw X-Wing public key, 1,216 bytes",
                       "the base64url SHA-256 of the TLS key's public point, 65 bytes uncompressed"]})


if __name__ == "__main__":
    main()
