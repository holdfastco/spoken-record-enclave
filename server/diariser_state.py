"""Nemotron's streaming state at the end of a part, as a fixed run of bytes: what the enclave hands a Mac sealed in its
reply, and what the Mac hands back with the track's next part, so that a person heard in several parts of a track stays
one voice (STORY-0266).

The state's layout, version 1, 551,178 bytes with an empty buffer and 2,080 more for each frame in it, 634,378 at most:

    1 byte          the state's version, 1
    1 byte          f, the count of frames in the first-in-first-out buffer, 0 to 40
    8 bytes         the count of silent frames, a whole number, big-endian, 0 to 2,147,483,647
    540,672 bytes   the cache: 264 frames of 512 numbers
    8,448 bytes     the cache's predictions: 264 frames of 8 numbers, each from 0 to 1
    2,048 * f       the buffer: f frames of 512 numbers
    32 * f          the buffer's predictions: f frames of 8 numbers, each from 0 to 1
    2,048 bytes     the mean silence embedding: 512 numbers

Every number but the count of silent frames is an IEEE 754 32-bit float, little-endian, frame after frame. The state
holds no name, no shape and no type: each is fixed by the version. The reader imports struct and math and nothing else,
so that bytes a stranger sent are never given to an archive reader, an unpickler or a library that interprets them;
tests/test_diariser_state.py holds it to that.

The version changes whenever the numbers' meaning does: it was measured with the NeMo commit, Nemotron's weights and the
four streaming settings below, and tests/test_diariser_state.py fails if requirements.in, weights.lock or
pipelines/nemotron.py name others, so that an image with another model, library or setting cannot take or hand out a
state under this version.
"""

import math
import struct

VERSION = 1
# What version 1 was measured with (EXPERIMENT-0011's cloud half): NeMo's speech library at this commit, Nemotron 3
# Diarization's .nemo of this SHA-256, and these streaming settings.
NEMO_COMMIT = "f47ddde246380a250bd868b51b4a7f3a2f3770f3"
WEIGHTS_SHA256 = "867c53f552998f772e5b5e5c082962ae85ee7ca5669c2bc17d7f615133d4e96d"
SETTINGS = {"chunk_len": 340, "chunk_right_context": 40, "fifo_len": 40, "spkcache_update_period": 300}

CACHE_FRAMES = 264
FIFO_MAX = 40
DIM = 512
SPEAKERS = 8
SILENT_MAX = 2**31 - 1

HEADER = 1 + 1 + 8
CACHE = CACHE_FRAMES * DIM * 4
CACHE_PREDS = CACHE_FRAMES * SPEAKERS * 4
FRAME = DIM * 4 + SPEAKERS * 4
MEAN = DIM * 4
FIXED = HEADER + CACHE + CACHE_PREDS + MEAN      # 551,178
LONGEST = FIXED + FIFO_MAX * FRAME              # 634,378


class Refused(Exception):
    """A state the reader will not take, with its code: state.bad_length, state.bad_version or state.bad_number."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def length(fifo_frames):
    return FIXED + fifo_frames * FRAME


def _floats(data, at, count):
    return struct.unpack_from(f"<{count}f", data, at)


def read(data):
    """The state's parts from its bytes, or Refused: a dict of fifo_frames and silent_frames, whole numbers, and of
    cache, cache_preds, fifo, fifo_preds and mean, each the bytes of its floats as they came."""
    data = bytes(data)
    if len(data) < HEADER or len(data) > LONGEST:
        raise Refused("state.bad_length")
    if data[0] != VERSION:
        raise Refused("state.bad_version")
    f = data[1]
    if f > FIFO_MAX:
        raise Refused("state.bad_number")
    if len(data) != length(f):
        raise Refused("state.bad_length")
    silent = struct.unpack_from(">Q", data, 2)[0]
    if silent > SILENT_MAX:
        raise Refused("state.bad_number")
    spans, at = {}, HEADER
    for name, size, is_prediction in (("cache", CACHE, False), ("cache_preds", CACHE_PREDS, True),
                                      ("fifo", f * DIM * 4, False), ("fifo_preds", f * SPEAKERS * 4, True),
                                      ("mean", MEAN, False)):
        for x in _floats(data, at, size // 4):
            if not math.isfinite(x) or (is_prediction and not 0.0 <= x <= 1.0):
                raise Refused("state.bad_number")
        spans[name] = data[at:at + size]
        at += size
    return {"fifo_frames": f, "silent_frames": silent, **spans}


def write(silent_frames, cache, cache_preds, fifo, fifo_preds, mean):
    """The state's bytes from its parts, each array the bytes of its little-endian 32-bit floats; then read back, so that
    the server never hands out a state its own reader would refuse. Raises Refused or ValueError if the parts are not of
    version 1's shape."""
    if len(fifo) % (DIM * 4) or len(fifo) // (DIM * 4) > FIFO_MAX:
        raise ValueError("the buffer is not whole frames of 512 numbers, 0 to 40 of them")
    f = len(fifo) // (DIM * 4)
    sizes = ((cache, CACHE), (cache_preds, CACHE_PREDS), (fifo_preds, f * SPEAKERS * 4), (mean, MEAN))
    if any(len(part) != size for part, size in sizes):
        raise ValueError("an array is not of version 1's shape")
    if not 0 <= int(silent_frames) <= SILENT_MAX:
        raise ValueError("the count of silent frames is out of range")
    out = (bytes([VERSION, f]) + struct.pack(">Q", int(silent_frames)) + bytes(cache) + bytes(cache_preds)
           + bytes(fifo) + bytes(fifo_preds) + bytes(mean))
    read(out)
    return out
