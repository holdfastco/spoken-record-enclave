"""Cutting a long track: pieces of at most a given length, each cut at the quietest point of its last 30 seconds."""

import numpy as np

RATE = 16000
FRAME = 0.1  # seconds over which loudness is measured


def _frame_rms(audio):
    n = int(FRAME * RATE)
    usable = len(audio) // n * n
    frames = audio[:usable].reshape(-1, n)
    return np.sqrt(np.mean(frames.astype(np.float64) ** 2, axis=1))


def _quietest(rms, lo_s, hi_s):
    lo, hi = int(lo_s / FRAME), max(int(lo_s / FRAME) + 1, int(hi_s / FRAME))
    window = rms[lo:hi]
    return (lo + int(np.argmin(window)) + 0.5) * FRAME if len(window) else hi_s


def pieces(audio, max_seconds, search_seconds=30.0):
    """[(start, end)] in seconds covering the whole track, none longer than max_seconds."""
    length = len(audio) / RATE
    rms = _frame_rms(audio)
    out, start = [], 0.0
    while length - start > max_seconds:
        cut = _quietest(rms, start + max_seconds - search_seconds, start + max_seconds)
        cut = min(max(cut, start + 1.0), start + max_seconds)
        out.append((start, cut))
        start = cut
    out.append((start, length))
    return out


def clip(audio, start, end):
    return audio[int(round(start * RATE)):int(round(end * RATE))]
