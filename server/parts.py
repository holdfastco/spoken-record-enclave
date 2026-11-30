"""A part of a recording as the Mac seals it, and the reply as the server seals it back.

The request's plaintext, version 1, opened with HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305, base mode) under the
info string REQUEST_INFO:

    1 byte    the layout's version, 1
    32 bytes  the Mac's own X25519 public key, which the reply is sealed to
    2 bytes   the language, one of the 25 the model takes, in ASCII ("en")
    1 byte    the count of tracks, 1 or 2
    then, for each track:
      1 byte  its source: 0 the microphone, 1 the system's audio; each source at most once
      4 bytes its length, big-endian
      ...     its .m4a

The reply's plaintext, sealed to the Mac's key under REPLY_INFO, is JSON:
{"v": 1, "tracks": [{"source", "seconds", "segments": [{start, end, text, rawLabel}]}], "changed_since_loaded": [names]}.
"""

import struct

VERSION = 1
REQUEST_INFO = b"spokenrecord-enclave request v1"
REPLY_INFO = b"spokenrecord-enclave reply v1"
SOURCES = {0: "microphone", 1: "system"}
# The 25 languages Parakeet TDT 0.6B v3 takes, as its model card lists them at the commit weights.lock pins.
LANGUAGES = frozenset({"en", "es", "fr", "de", "bg", "hr", "cs", "da", "nl", "et", "fi", "el", "hu", "it", "lv", "lt",
                       "mt", "pl", "pt", "ro", "sk", "sl", "sv", "ru", "uk"})


class BadPart(Exception):
    """The plaintext is not a part of the layout above: refused as transcribe.bad_part."""


def parse(plain):
    """(the Mac's public key, the language, [(source, bytes)]) from the opened plaintext, or BadPart."""
    if len(plain) < 1 + 32 + 2 + 1 or plain[0] != VERSION:
        raise BadPart("not version 1")
    client = bytes(plain[1:33])
    try:
        language = plain[33:35].decode("ascii")
    except UnicodeDecodeError:
        raise BadPart("the language is not ASCII") from None
    if language not in LANGUAGES:
        raise BadPart("a language the model does not take")
    count = plain[35]
    if count not in (1, 2):
        raise BadPart("not one or two tracks")
    tracks, at, seen = [], 36, set()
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
        tracks.append((SOURCES[source], bytes(plain[at:at + length])))
        at += length
    if at != len(plain):
        raise BadPart("bytes after the last track")
    return client, language, tracks


def build(client_public_key, language, tracks):
    """The plaintext for (source name, bytes) tracks: what a Mac seals, for the tests and the fixtures."""
    codes = {name: code for code, name in SOURCES.items()}
    out = bytes([VERSION]) + client_public_key + language.encode("ascii") + bytes([len(tracks)])
    for source, data in tracks:
        out += bytes([codes[source]]) + struct.pack(">I", len(data)) + data
    return out


def track_seconds_header(tracks):
    """X-Track-Seconds, in the clear: microphone=600.000;system=598.240."""
    return ";".join(f"{t['source']}={t['seconds']:.3f}" for t in tracks)
