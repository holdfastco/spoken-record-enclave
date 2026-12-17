"""A part of a recording as the Mac seals it, and the reply as the server seals it back.

The request's plaintext, version 2 or version 3, opened with HPKE (X-Wing, the hybrid of ML-KEM-768 and X25519, with HKDF-SHA256
and AES-256-GCM, base mode, no associated data: xwing.SUITE) under the info string REQUEST_INFO:

    1 byte       the layout's version, 2
    1,216 bytes  the Mac's own X-Wing public key, which the reply is sealed to: its ML-KEM-768 encapsulation key,
                 1,184 bytes, then its X25519 public key, 32 bytes
    2 bytes      the language, one of the 25 the model takes, in ASCII ("en")
    1 byte       the count of tracks, 1 or 2
    then, for each track:
      1 byte     its source: 0 the microphone, 1 the system's audio; each source at most once
      4 bytes    its length, big-endian
      ...        its .m4a
      and, in version 3 alone (STORY-0266):
      4 bytes    its state's length, big-endian, 0 for none
      ...        its state, the diariser's state the track's previous part left (diariser_state.py)
      1 byte     1 if the Mac wants this track's state at the part's end sent back, 0 if not

Each track is whole before the next begins. The sealing and its two info strings are the same for both layouts: the
strings name the sealing, not the layout, which is the plaintext's first byte. A machine that takes both says so in its
answer to /attest, "layouts": [2, 3].

Version 1, whose key was X25519's 32 bytes, is refused: the job's key is an X-Wing key, so nothing sealed for version 1
opens, and a plaintext that names version 1 is not this layout.

The reply's plaintext, sealed to the Mac's key under REPLY_INFO, is JSON. A part of version 2 is answered
{"v": 1, "tracks": [{"source", "seconds", "segments": [{start, end, text, rawLabel}]}], "changed_since_loaded": [names]};
a part of version 3 is answered "v": 2, each track with three more fields: "voices", "carried" or "fresh"; "stateRefused",
null or the code the state was refused with; and "state", the state at the track's end in base64url, or null when the
Mac did not ask for it or none was handed out.
"""

import struct

import xwing

VERSION = 2
VERSIONS = (2, 3)
REQUEST_INFO = b"spokenrecord-enclave request v2"
REPLY_INFO = b"spokenrecord-enclave reply v2"
KEY = xwing.LENGTH
SOURCES = {0: "microphone", 1: "system"}
# The 25 languages Parakeet TDT 0.6B v3 takes, as its model card lists them at the commit weights.lock pins.
LANGUAGES = frozenset({"en", "es", "fr", "de", "bg", "hr", "cs", "da", "nl", "et", "fi", "el", "hu", "it", "lv", "lt",
                       "mt", "pl", "pt", "ro", "sk", "sl", "sv", "ru", "uk"})


class BadPart(Exception):
    """The plaintext is not a part of the layout above: refused as transcribe.bad_part."""


class Track:
    """One track of a part: its source's name, its audio, its state or None, and whether its state is asked back."""

    __slots__ = ("source", "audio", "state", "ask")

    def __init__(self, source, audio, state=None, ask=False):
        self.source, self.audio, self.state, self.ask = source, audio, state, ask

    def __eq__(self, other):
        return isinstance(other, Track) and all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    def __repr__(self):
        return f"Track({self.source!r}, {len(self.audio)} bytes, state {None if self.state is None else len(self.state)}, ask {self.ask})"


def parse(plain):
    """(the layout's version, the Mac's public key, the language, [Track]) from the opened plaintext, or BadPart. A
    state's own bytes are not read here: diariser_state.read reads them, and a state it refuses never refuses the part."""
    if len(plain) < 1 + KEY + 2 + 1 or plain[0] not in VERSIONS:
        raise BadPart("not version 2 or 3")
    version = plain[0]
    try:
        client = xwing.public_key(plain[1:1 + KEY])
    except ValueError:
        raise BadPart("the Mac's key is not an X-Wing public key") from None
    try:
        language = plain[1 + KEY:3 + KEY].decode("ascii")
    except UnicodeDecodeError:
        raise BadPart("the language is not ASCII") from None
    if language not in LANGUAGES:
        raise BadPart("a language the model does not take")
    count = plain[3 + KEY]
    if count not in (1, 2):
        raise BadPart("not one or two tracks")
    tracks, at, seen = [], 4 + KEY, set()
    for _ in range(count):
        if at + 5 > len(plain):
            raise BadPart("a track's header runs past the end")
        source, length = plain[at], struct.unpack(">I", plain[at + 1:at + 5])[0]
        if source not in SOURCES or source in seen:
            raise BadPart("an unknown or repeated source")
        seen.add(source)
        at += 5
        if length == 0 or at + length > len(plain):
            raise BadPart("a track's length runs past the end")
        audio = bytes(plain[at:at + length])
        at += length
        state, ask = None, False
        if version == 3:
            if at + 4 > len(plain):
                raise BadPart("a state's length runs past the end")
            state_length = struct.unpack(">I", plain[at:at + 4])[0]
            at += 4
            if at + state_length + 1 > len(plain):
                raise BadPart("a state runs past the end")
            state = bytes(plain[at:at + state_length]) if state_length else None
            at += state_length
            if plain[at] not in (0, 1):
                raise BadPart("the byte that asks for the state back is neither 0 nor 1")
            ask = plain[at] == 1
            at += 1
        tracks.append(Track(SOURCES[source], audio, state, ask))
    if at != len(plain):
        raise BadPart("bytes after the last track")
    return version, client, language, tracks


def build(client_public_key, language, tracks, version=VERSION):
    """The plaintext for the Mac's raw public key and its tracks, each (source name, bytes) or, for version 3, (source
    name, bytes, state or None, ask): what a Mac seals, for the tests and the fixtures."""
    codes = {name: code for code, name in SOURCES.items()}
    out = bytes([version]) + client_public_key + language.encode("ascii") + bytes([len(tracks)])
    for track in tracks:
        source, data = track[0], track[1]
        out += bytes([codes[source]]) + struct.pack(">I", len(data)) + data
        if version == 3:
            state = track[2] if len(track) > 2 and track[2] is not None else b""
            ask = len(track) > 3 and bool(track[3])
            out += struct.pack(">I", len(state)) + state + bytes([1 if ask else 0])
    return out


def track_seconds_header(tracks):
    """X-Track-Seconds, in the clear: microphone=600.000;system=598.240."""
    return ";".join(f"{t['source']}={t['seconds']:.3f}" for t in tracks)
