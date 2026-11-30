"""The queue's ticket, checked on every request of the open port before anything is made or read.

A ticket is base64url(payload) + "." + base64url(signature), the signature Ed25519 over the payload's bytes, carried in
the header X-Spoken-Record-Ticket. The payload is a JSON object of exactly seven fields:

    v        1
    kid      the signing key's id: the first 8 bytes of the SHA-256 of its raw 32-byte public key, in hex
    tid      the ticket's own random identifier
    machine  the instance id, as Google gives it, of the one machine the ticket is for
    rec      the recording's random identifier
    part     the part's number
    exp      when the ticket expires, in Unix seconds

The checks run in this order, and the first that fails answers with its own status and code:

    1  no header                                                    401 ticket.missing
    2  not two base64url parts of a JSON payload of the seven fields 401 ticket.malformed
    3  no key with that id under this machine's project             401 ticket.unknown_key
    4  the signature does not verify                                401 ticket.bad_signature
    5  the ticket is for another machine                            403 ticket.other_machine
    6  it expired more than 5 seconds ago                           403 ticket.expired
    7  it expires more than 15 minutes ahead                        403 ticket.too_far_ahead
    8  it has already attested (on /attest), or already begun a
       transcription (on /transcribe)                               409 ticket.used

The keys are the image's own, ticket-keys.json: for each Google project, at most two public keys. A machine accepts
only the keys filed under the project its launcher's token names, so one image can serve two environments and a ticket
signed with one environment's key is refused on the other's machines. Only a validly signed ticket is remembered as
used, until five minutes after it expires, so a stranger cannot grow the list.
"""

import base64
import binascii
import hashlib
import json
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HEADER = "X-Spoken-Record-Ticket"
FIELDS = ("v", "kid", "tid", "machine", "rec", "part", "exp")
GRACE_SECONDS = 5
FURTHEST_AHEAD_SECONDS = 15 * 60
REMEMBERED_AFTER_EXPIRY_SECONDS = 5 * 60
USES = ("attest", "transcribe")


class Refused(Exception):
    """A refusal: the HTTP status and the code the body carries, and nothing else."""

    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def b64url_decode(text):
    if not isinstance(text, str) or not text or any(c not in _B64URL for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def key_id(raw_public_key):
    return hashlib.sha256(raw_public_key).digest()[:8].hex()


def load_keys(text, project):
    """The public keys filed under `project` in ticket-keys.json, by id. A file whose id is not its key's, or that files
    more than two keys under one project, is refused, so that a mistake in the image is seen at its first start."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("ticket-keys.json is not an object of projects")
    keys = {}
    for entry in data.get(project, []):
        raw = base64.b64decode(entry["key"], validate=True)
        if len(raw) != 32:
            raise ValueError("a ticket key is not 32 bytes")
        if entry["kid"] != key_id(raw):
            raise ValueError("a ticket key's id is not its key's")
        keys[entry["kid"]] = Ed25519PublicKey.from_public_bytes(raw)
    if len(keys) > 2:
        raise ValueError("more than two ticket keys under one project")
    return keys


def _payload(ticket):
    parts = ticket.split(".")
    if len(parts) != 2:
        raise ValueError("not two parts")
    payload_bytes = b64url_decode(parts[0])
    signature = b64url_decode(parts[1])
    payload = json.loads(payload_bytes.decode("utf-8"))
    if not isinstance(payload, dict) or set(payload) != set(FIELDS):
        raise ValueError("not the seven fields")
    ok = (payload["v"] == 1 and type(payload["v"]) is int
          and isinstance(payload["kid"], str) and isinstance(payload["tid"], str) and payload["tid"]
          and isinstance(payload["machine"], str) and payload["machine"]
          and isinstance(payload["rec"], str) and payload["rec"]
          and type(payload["part"]) is int and payload["part"] >= 0
          and type(payload["exp"]) is int)
    if not ok:
        raise ValueError("a field of the wrong kind")
    return payload, payload_bytes, signature


class Tickets:
    """The checks, and the tickets used, for one machine."""

    def __init__(self, keys, instance_id, clock=time.time):
        self.keys = keys
        self.instance_id = instance_id
        self.clock = clock
        self.used = {use: {} for use in USES}   # use -> {tid: exp}
        self.lock = threading.Lock()

    def check(self, header, use, mark=True):
        """The ticket's payload if every check passes; else Refused, by the first that fails. With mark, the ticket is
        remembered as used for `use` in the same step, so that two requests at once cannot both pass check 8."""
        if not header:
            raise Refused(401, "ticket.missing")
        try:
            payload, payload_bytes, signature = _payload(header)
        except (ValueError, UnicodeDecodeError, binascii.Error):
            raise Refused(401, "ticket.malformed") from None
        key = self.keys.get(payload["kid"])
        if key is None:
            raise Refused(401, "ticket.unknown_key")
        try:
            key.verify(signature, payload_bytes)
        except InvalidSignature:
            raise Refused(401, "ticket.bad_signature") from None
        if payload["machine"] != self.instance_id:
            raise Refused(403, "ticket.other_machine")
        now = self.clock()
        if payload["exp"] < now - GRACE_SECONDS:
            raise Refused(403, "ticket.expired")
        if payload["exp"] > now + FURTHEST_AHEAD_SECONDS:
            raise Refused(403, "ticket.too_far_ahead")
        with self.lock:
            self._forget(now)
            if payload["tid"] in self.used[use]:
                raise Refused(409, "ticket.used")
            if mark:
                self.used[use][payload["tid"]] = payload["exp"]
        return payload

    def mark(self, payload, use):
        """Remembers a checked ticket as used for `use`; False if it already was."""
        with self.lock:
            self._forget(self.clock())
            if payload["tid"] in self.used[use]:
                return False
            self.used[use][payload["tid"]] = payload["exp"]
            return True

    def _forget(self, now):
        for remembered in self.used.values():
            for tid in [t for t, exp in remembered.items() if exp + REMEMBERED_AFTER_EXPIRY_SECONDS < now]:
                del remembered[tid]
