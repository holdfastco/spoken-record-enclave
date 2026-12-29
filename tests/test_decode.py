"""decode_m4a, with the real AAC decoder: the samples of the app's kind of file, to the last one, and its two clocks. Needs
the image's av and numpy; every sound is a tone, noise or silence made here."""

import io
import math
import os
import random
import struct
import subprocess
import sys
import textwrap
import time
import unittest
from unittest import mock

import av
import numpy as np

from support import ROOT, S
import m4a
from m4a_files import full, make, note_item, note_text, numbers, udta


def encoded(samples):
    """AAC frames of these floats, as the app's settings make them: 16 kHz, one channel, 32 kbit/s."""
    encoder = av.CodecContext.create("aac", "w")
    encoder.sample_rate, encoder.layout, encoder.format, encoder.bit_rate = 16000, "mono", "fltp", 32000
    out = []
    for i in range(0, len(samples), 1024):
        piece = (samples[i:i + 1024] + [0.0] * 1024)[:1024]
        frame = av.AudioFrame(format="fltp", layout="mono", samples=1024)
        frame.planes[0].update(struct.pack("<1024f", *piece))
        frame.sample_rate, frame.pts = 16000, i
        out += [bytes(p) for p in encoder.encode(frame)]
    return out + [bytes(p) for p in encoder.encode(None)]


def by_the_container(data):
    """The same file through the library's own container and resampler, as release 4 decoded it."""
    container = av.open(io.BytesIO(data))
    try:
        resampler = av.AudioResampler(format="flt", layout="mono", rate=16000)
        chunks = []
        for frame in container.decode(container.streams.audio[0]):
            chunks += [o.to_ndarray().reshape(-1) for o in resampler.resample(frame)]
        chunks += [o.to_ndarray().reshape(-1) for o in resampler.resample(None)]
    finally:
        container.close()
    return np.concatenate(chunks).astype(np.float32)


TONE = encoded([0.4 * math.sin(i / 7) for i in range(16000 * 3)])
NOISE = encoded([random.Random(1).uniform(-1, 1) for _ in range(16000 * 3)])
SILENCE = encoded([0.0] * 16000)


class TheSamples(unittest.TestCase):
    def test_they_are_release_4s_to_the_last_one_whichever_box_is_first(self):
        for name, frames in (("a tone", TONE), ("noise", NOISE), ("silence", SILENCE)):
            for mdat_first in (False, True):
                with self.subTest(name, mdat_first=mdat_first):
                    data = make(frames, end=454, mdat_first=mdat_first)
                    mine, theirs = S.decode_m4a(data), by_the_container(data)
                    self.assertEqual((mine.dtype, mine.shape), (theirs.dtype, theirs.shape))
                    self.assertEqual(len(mine), len(frames) * 1024 - 2112 - 454)
                    self.assertTrue((mine == theirs).all())

    def test_720_seconds_exactly_are_decoded_and_one_frame_past_the_most_is_too_long(self):
        frames = (TONE * 300)[:11253]
        audio = S.decode_m4a(make(frames, end=11253 * 1024 - 2112 - 720 * 16000))
        self.assertEqual(len(audio), 720 * 16000)
        with mock.patch("av.CodecContext") as decoder, self.assertRaises(m4a.TooLong):
            S.decode_m4a(make((TONE * 300)[:m4a.FRAMES_MOST + 1]))
        decoder.create.assert_not_called()

    def test_the_most_a_file_may_hold_is_decoded_or_refused_soon(self):
        made = random.Random(2)
        for frames in ([b"\x01" * 1024] * m4a.FRAMES_MOST, (NOISE * 300)[:m4a.FRAMES_MOST],
                       [made.randbytes(700) for _ in range(m4a.FRAMES_MOST)]):
            started = time.monotonic()
            try:
                S.decode_m4a(make(frames))
            except Exception:  # noqa: BLE001 - either answer, in time
                pass
            self.assertLess(time.monotonic() - started, 15)

    def test_the_library_is_given_no_file_and_each_packet_is_its_own(self):
        made_by, packet = [], av.Packet

        def made(given=None):
            made_by.append(type(given))
            return packet(given)

        with mock.patch("av.open", side_effect=AssertionError("a file was opened")), mock.patch("av.Packet", made):
            S.decode_m4a(make(SILENCE))
        self.assertEqual(made_by, [int] * len(SILENCE))

    def test_each_track_has_a_decoder_of_its_own(self):
        first = S.decode_m4a(make(SILENCE))
        S.decode_m4a(make(NOISE))
        self.assertTrue((S.decode_m4a(make(SILENCE)) == first).all())

    def test_a_frame_that_does_not_decode_is_refused(self):
        with self.assertRaises(Exception):
            S.decode_m4a(make(TONE[:5] + [b"\xff" * 200] + TONE[5:]))

    def test_a_frame_of_another_shape_is_refused(self):
        for samples, rate, channels in ((2048, 16000, 1), (1024, 32000, 1), (1024, 16000, 2)):
            frame = mock.Mock(samples=samples, sample_rate=rate)
            frame.layout.nb_channels = channels
            with mock.patch("av.CodecContext") as decoder, self.assertRaisesRegex(ValueError, "another shape"):
                decoder.create.return_value.decode.return_value = [frame]
                S.decode_m4a(make(SILENCE))
            frame.to_ndarray.assert_not_called()

    def test_a_note_that_leaves_no_sample_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no sample is left"):
            S.decode_m4a(make(SILENCE[:3], start=2048, end=1024))
        self.assertEqual(len(S.decode_m4a(make(SILENCE[:3], start=2047, end=1024))), 1)

    def test_with_no_note_every_sample_is_there(self):
        self.assertEqual(len(S.decode_m4a(make(SILENCE, udta=None))), len(SILENCE) * 1024)


class TheClocks(unittest.TestCase):
    def decoding(self, each):
        """decode_m4a with a decoder that calls `each` for a frame and gives nothing; the calls it had."""
        calls = []
        with mock.patch("av.CodecContext") as decoder:
            decoder.create.return_value.decode.side_effect = lambda packet: calls.append(each()) or []
            with self.assertRaises((TimeoutError, ValueError)) as caught:   # with no frame there is nothing to join
                S.decode_m4a(make(TONE))
        return calls, caught.exception

    def test_a_track_that_takes_the_processor_too_long_is_refused_between_two_frames(self):
        def works():
            until = time.thread_time() + 0.05
            while time.thread_time() < until:
                pass
        with mock.patch.object(S, "DECODE_SECONDS", 0.2):
            calls, raised = self.decoding(works)
        self.assertIsInstance(raised, TimeoutError)
        self.assertLess(len(calls), 10)

    def test_a_track_that_only_waits_its_turn_is_not_refused(self):
        with mock.patch.object(S, "DECODE_SECONDS", 0.2):
            calls, raised = self.decoding(lambda: time.sleep(0.04))     # about two seconds in all
        self.assertNotIsInstance(raised, TimeoutError)
        self.assertEqual(len(calls), len(TONE) + 1)

    def test_the_last_clock_is_set_before_the_reader_and_cancelled_on_every_way_out(self):
        reads = m4a.read
        for name, data, raises in (("decoded", make(SILENCE), None), ("refused", b"not audio", m4a.NotRead),
                                   ("too long", make(SILENCE, stsz=full(b"stsz", numbers(9, m4a.FRAMES_MOST + 1))), m4a.TooLong),
                                   ("no sample", make(SILENCE[:1], udta=udta(note_item(note_text(1024, 0)))), ValueError)):
            told = []
            with self.subTest(name), \
                    mock.patch.object(S.faulthandler, "dump_traceback_later", lambda s, exit, file: told.append(("set", s, exit))), \
                    mock.patch.object(S.faulthandler, "cancel_dump_traceback_later", lambda: told.append("cancelled")), \
                    mock.patch.object(S.m4a, "read", lambda d: told.append("read") or reads(d)):
                if raises:
                    with self.assertRaises(raises):
                        S.decode_m4a(data)
                else:
                    S.decode_m4a(data)
                self.assertEqual(told, [("set", 60, True), "read", "cancelled"])

    def child(self, code):
        started = time.monotonic()
        code = "import sys; sys.path[:0] = ['server', 'tests']\nimport m4a_files, server as S\nS.DECODE_ENDS_SECONDS = 1\n" + textwrap.dedent(code)
        ran = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, timeout=60, env={**os.environ})
        return ran.returncode, ran.stdout, ran.stderr, time.monotonic() - started

    def test_a_decoder_that_never_returns_and_holds_pythons_lock_ends_the_process(self):
        code, out, err, took = self.child("""
            import ctypes
            S.m4a.read = lambda data: ctypes.PyDLL(None).sleep(40)
            S.decode_m4a(b"")
            print("it came back")
        """)
        self.assertEqual((code, out, err), (1, b"", b""))
        self.assertLess(took, 30)

    def test_one_frame_that_never_returns_ends_the_process_after_others_did(self):
        code, out, err, took = self.child("""
            import ctypes, unittest.mock as mock
            calls = []
            def decode(packet):
                calls.append(packet)
                if len(calls) > 3:
                    ctypes.PyDLL(None).sleep(40)
                return []
            with mock.patch("av.CodecContext") as decoder:
                decoder.create.return_value.decode = decode
                S.decode_m4a(m4a_files.make([b"\\x01"] * 9))
            print("it came back")
        """)
        self.assertEqual((code, out, err), (1, b"", b""))
        self.assertLess(took, 30)

    def test_a_slow_track_whose_frames_go_on_does_not_end_the_process(self):
        code, out, err, _ = self.child("""
            import time, unittest.mock as mock
            with mock.patch("av.CodecContext") as decoder:
                decoder.create.return_value.decode = lambda packet: time.sleep(0.1) or []
                try:
                    S.decode_m4a(m4a_files.make([b"\\x01"] * 25))
                except ValueError:
                    print("still here")
        """)
        self.assertEqual((code, out.strip(), err), (0, b"still here", b""))

    def test_once_a_track_is_decoded_or_refused_the_process_goes_on(self):
        code, out, err, _ = self.child("""
            import time
            for data in (b"not audio", m4a_files.make([b"\\x01"] * 20000), m4a_files.make([b"\\xff" * 9] * 9)):
                try:
                    S.decode_m4a(data)
                except Exception as e:
                    print(type(e).__name__)
            time.sleep(2)
            print("still here")
        """)
        self.assertEqual((code, err), (0, b""))
        self.assertEqual(out.split()[:2] + out.split()[-2:], [b"NotRead", b"TooLong", b"still", b"here"])


if __name__ == "__main__":
    unittest.main()
