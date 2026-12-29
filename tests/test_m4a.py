"""m4a.py reads the kind of file the app sends and no other: the frames as they were put in, the note's two numbers, and
each rule by a file that keeps every rule but that one."""

import os
import re
import time
import tracemalloc
import unittest

import support  # noqa: F401 - puts server/ on the path
import m4a
from m4a_files import (box, esds, full, make, note_item, note_text, numbers, sample_entry, udta)

FRAMES = [bytes([i % 251 + 1]) * (100 + i % 7) for i in range(20)]
MOST = m4a.FRAMES_MOST


def stsd(*entries, count=None):
    return full(b"stsd", numbers(len(entries) if count is None else count), *entries)


class TheAppsKind(unittest.TestCase):
    def test_the_frames_come_out_as_they_went_in_whichever_box_is_first(self):
        for mdat_first in (False, True):
            for per_chunk in (1, 8, 20, 50):
                with self.subTest(mdat_first=mdat_first, per_chunk=per_chunk):
                    data = make(FRAMES, end=454, mdat_first=mdat_first, per_chunk=per_chunk)
                    self.assertEqual(m4a.read(data), (FRAMES, 2112, 454))

    def test_one_size_for_every_frame(self):
        frames = [b"\x01" * 9] * 20
        self.assertEqual(m4a.read(make(frames, stsz=full(b"stsz", numbers(9, 20))))[0], frames)

    def test_a_box_it_does_not_know_changes_nothing_wherever_it_is(self):
        new = box(b"new ", b"\xff" * 40)
        for where in ("in_stbl", "in_moov", "at_top"):
            with self.subTest(where):
                self.assertEqual(m4a.read(make(FRAMES, **{where: new + new}))[0], FRAMES)
        entry = sample_entry(inside=new + esds() + new)
        self.assertEqual(m4a.read(make(FRAMES, stsd=stsd(entry)))[0], FRAMES)
        edits = box(b"edts", full(b"elst", numbers(1, 1000, 2112, 65536)))
        self.assertEqual(m4a.read(make(FRAMES, in_moov=edits)), (FRAMES, 2112, 0))

    def test_a_track_of_the_longest_length_is_read_soon(self):
        frames = [b"\x01" * 700] * MOST
        started = time.monotonic()
        self.assertEqual(len(m4a.read(make(frames))[0]), MOST)
        self.assertLess(time.monotonic() - started, 5)

    def test_the_most_frames_hold_720_seconds_and_what_the_note_leaves_out(self):
        self.assertEqual(MOST, 11254)
        self.assertGreaterEqual(MOST * 1024 - 3072 - 1024, 720 * 16000)

    def test_it_imports_struct_and_re_and_nothing_else(self):
        with open(os.path.join(support.ROOT, "server", "m4a.py"), encoding="utf-8") as f:
            self.assertEqual(re.findall(r"^\s*(?:import|from) (\w+)", f.read(), re.M), ["re", "struct"])


class TheNote(unittest.TestCase):
    def numbers_of(self, *items):
        return m4a.read(make(FRAMES, udta=udta(*items)))[1:]

    def test_it_is_found_by_its_name_among_others(self):
        other = note_item(b"made up", name=b"made up")
        two_values = box(b"----", full(b"mean", b"x"), full(b"name", b"y"), box(b"data", bytes(8)), box(b"data", bytes(8)))
        self.assertEqual(self.numbers_of(other, two_values, note_item(note_text(2112, 9))), (2112, 9))
        self.assertEqual(self.numbers_of(note_item(note_text(2112, 9), mean=b"made.up")), (0, 0))

    def test_each_number_at_its_most_and_one_past_it(self):
        self.assertEqual(self.numbers_of(note_item(note_text(3072, 1024))), (3072, 1024))
        self.assertEqual(self.numbers_of(note_item(note_text(3073, 0))), (0, 0))
        self.assertEqual(self.numbers_of(note_item(note_text(0, 1025))), (0, 0))

    def test_none_or_one_of_another_form_leaves_nothing_out(self):
        self.assertEqual(m4a.read(make(FRAMES, udta=None)), (FRAMES, 0, 0))
        for made in (box(b"udta"), box(b"udta", full(b"meta")), udta()):
            self.assertEqual(m4a.read(make(FRAMES, udta=made)), (FRAMES, 0, 0))
        for text in (b"", b" 00000000 00000840", note_text(2112, 9) + b" 1", note_text(2112, 9)[1:],
                     note_text(2112, 9).replace(b"840", b"8g0")):
            self.assertEqual(self.numbers_of(note_item(text)), (0, 0), text)

    def test_a_second_one_is_refused(self):
        item = note_item(note_text(2112, 9))
        with self.assertRaises(m4a.NotRead):
            self.numbers_of(item, item)
        with self.assertRaises(m4a.NotRead):
            self.numbers_of(box(b"----", item[8:], box(b"data", bytes(8), note_text(0, 0))))

    def test_the_boxes_on_the_way_keep_the_rules(self):
        for made in (box(b"udta", box(b"meta", bytes(3))), box(b"udta", full(b"meta", bytes(7))),
                     box(b"udta", full(b"meta", box(b"ilst", numbers(9)))), udta(box(b"----", numbers(7) + b"mean"))):
            with self.assertRaises(m4a.NotRead):
                m4a.read(make(FRAMES, udta=made))


class EachRule(unittest.TestCase):
    """Each file keeps every rule but the one its name says."""

    def refused(self, data, by=m4a.NotRead, says=None):
        started = time.monotonic()
        tracemalloc.start()
        try:
            with self.assertRaises(by) as caught:
                m4a.read(data)
            if says:
                self.assertEqual(str(caught.exception), says)
            self.assertLess(tracemalloc.get_traced_memory()[1], 64 * 2**20)
        finally:
            tracemalloc.stop()
        self.assertLess(time.monotonic() - started, 5)

    def test_boxes(self):
        whole = make(FRAMES)
        for left in range(1, 8):
            self.refused(whole + bytes(left), says="bytes left over")
        for size in (0, 1, 7, 9):
            self.refused(whole + numbers(size) + b"new ", says="a box's length")
        self.refused(whole[:-1], says="a box's length")
        self.refused(b"", says="a box is missing")
        self.refused(make(FRAMES, at_top=box(b"new ") * 300), says="too many boxes")

    def test_one_of_each(self):
        whole = make(FRAMES)
        at = whole.index(b"moov") - 4
        moov = whole[at:at + int.from_bytes(whole[at:at + 4], "big")]
        inner = moov[moov.index(b"trak") - 4:]
        trak = inner[:int.from_bytes(inner[:4], "big")]
        for data in (whole + moov, whole + box(b"mdat"), make(FRAMES, in_moov=trak), make(FRAMES, in_moov=udta()),
                     make(FRAMES, in_stbl=full(b"stsz", numbers(9, 20))),
                     make(FRAMES, udta=box(b"udta", full(b"meta"), full(b"meta"))),
                     make(FRAMES, stsd=stsd(sample_entry(inside=esds() + esds())))):
            self.refused(data, says="a second box of one name")

    def test_no_fragments(self):
        self.refused(make(FRAMES, at_top=box(b"moof")), says="a file in fragments")
        self.refused(make(FRAMES, in_moov=box(b"mvex")), says="a file in fragments")

    def test_each_box_it_needs(self):
        for name in ("stsd", "stts", "stsz", "stsc"):
            self.refused(make(FRAMES, **{name: None}), says="a box is missing")
        self.refused(make(FRAMES, stco=lambda starts: b""), says="a box is missing")
        self.refused(make(FRAMES, mdat=b""), says="a box is missing")

    def test_what_the_sound_is(self):
        for made in (stsd(), stsd(sample_entry(), sample_entry()), stsd(sample_entry(), count=2), full(b"stsd")):
            self.refused(make(FRAMES, stsd=made), says="not one sample description")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(), sample_entry(), count=1)), says="not one entry of AAC")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(name=b"alac"))), says="not one entry of AAC")
        self.refused(make(FRAMES, stsd=stsd(box(b"mp4a", bytes(27)))), says="a box shorter than its fields")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(version=1))), says="a sample entry of another version")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(channels=6))), says="a count of channels")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(rate=48000))), says="not 16 kHz")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(inside=box(b"new ")))), says="a box is missing")
        self.refused(make(FRAMES, stsd=stsd(sample_entry(inside=esds(kind=0x6B)))), says="a decoder's descriptor")
        for configuration in (b"", b"\x14", b"\x14\x10", b"\x11\x90", b"\x14\x08\x00"):
            self.refused(make(FRAMES, stsd=stsd(sample_entry(inside=esds(configuration)))), says="another configuration")

    def test_the_descriptors_lengths(self):
        for made, says in ((b"", "a descriptor is missing"), (b"\x04\x00", "a descriptor is missing"),
                           (b"\x03", "a descriptor's length"), (b"\x03\x80", "a descriptor's length"),
                           (b"\x03\x80\x80\x80\x80\x00", "a descriptor's length"),
                           (b"\x03\x7f\x00", "a descriptor's length"), (b"\x03\x02\x00\x00", "a stream's descriptor"),
                           (b"\x03\x03\x00\x00\x80", "a stream's descriptor"),
                           (b"\x03\x05\x00\x00\x00\x04\x00", "a decoder's descriptor")):
            self.refused(make(FRAMES, stsd=stsd(sample_entry(inside=full(b"esds", made)))), says=says)
        self.refused(make(FRAMES, stsd=stsd(sample_entry(inside=box(b"esds")))), says="a descriptor is missing")

    def test_each_table_fills_its_box(self):
        filled = "a table that does not fill its box"
        for count in (0, 19, 21):
            self.refused(make(FRAMES, stsz=full(b"stsz", numbers(0, count, *map(len, FRAMES)))), says=filled)
        self.refused(make(FRAMES, stsz=full(b"stsz", numbers(9, 20, 0))), says=filled)
        self.refused(make(FRAMES, stts=full(b"stts", numbers(2, 20, 1024))), says=filled)
        self.refused(make(FRAMES, stsc=full(b"stsc", numbers(3, 1, 8, 1, 3, 4, 1))), says=filled)
        self.refused(make(FRAMES, stco=lambda s: full(b"stco", numbers(len(s) + 1, *s))), says=filled)
        for name, made in (("stsz", full(b"stsz", numbers(0))), ("stts", full(b"stts")), ("stsc", full(b"stsc"))):
            self.refused(make(FRAMES, **{name: made}), says="a box shorter than its fields")
        self.refused(make(FRAMES, stco=lambda s: full(b"stco")), says="a box shorter than its fields")

    def test_no_table_is_empty(self):
        self.refused(make([]), says="an empty table")
        self.refused(make(FRAMES, stsz=full(b"stsz", numbers(9, 0))), says="an empty table")
        self.refused(make(FRAMES, stts=full(b"stts", numbers(0))), says="an empty table")
        self.refused(make(FRAMES, stsc=full(b"stsc", numbers(0))), says="an empty table")
        self.refused(make(FRAMES, stco=lambda s: full(b"stco", numbers(0))), says="an empty table")

    def test_one_frame_more_than_the_longest_track_is_too_long(self):
        self.refused(make([b"\x01"] * (MOST + 1)), by=m4a.TooLong)
        self.refused(make(FRAMES, stsz=full(b"stsz", numbers(9, MOST + 1))), by=m4a.TooLong)
        rows = MOST + 1
        self.refused(make(FRAMES, stts=full(b"stts", numbers(rows, *[1, 1024] * rows))), by=m4a.TooLong)
        self.refused(make(FRAMES, stsc=full(b"stsc", numbers(rows, *[1, 1, 1] * rows))), by=m4a.TooLong)
        self.refused(make(FRAMES, stco=lambda s: full(b"stco", numbers(rows, *[100] * rows))), by=m4a.TooLong)

    def test_the_two_counts_of_frames_agree(self):
        for made in (numbers(1, 19, 1024), numbers(1, 21, 1024), numbers(2, 20, 1024, 1, 1024)):
            self.refused(make(FRAMES, stts=full(b"stts", made)), says="two counts of frames")
        self.assertEqual(m4a.read(make(FRAMES, stts=full(b"stts", numbers(2, 19, 1024, 1, 500))))[0], FRAMES)

    def test_a_frames_length(self):
        for length in (1, 1024):
            frames = FRAMES + [b"\x01" * length]
            self.assertEqual(m4a.read(make(frames))[0], frames)
        for length in (0, 1025):
            self.refused(make(FRAMES + [b"\x01" * length]), says="a frame's length")
        self.refused(make(FRAMES, stsz=full(b"stsz", numbers(1025, 20))), says="a frame's length")

    def test_the_runs(self):
        for runs, says in (((2, 8, 1), "the first run"), ((0, 8, 1), "the first run"),
                           ((1, 8, 1, 1, 4, 1), "the runs' order"), ((1, 8, 1, 3, 4, 1, 2, 1, 1), "the runs' order"),
                           ((1, 8, 1, 4, 4, 1), "the runs' order"),
                           ((1, 0, 1, 3, 20, 1), "a run"), ((1, 8, 2, 3, 4, 1), "a run"),
                           ((1, 8, 1), "the frames the chunks hold"), ((1, 6, 1), "the frames the chunks hold")):
            self.refused(make(FRAMES, stsc=full(b"stsc", numbers(len(runs) // 3, *runs))), says=says)

    def test_every_frame_lies_in_the_frames_box(self):
        def moved(by, which):
            return lambda s: full(b"stco", numbers(len(s), *[x + (by if i == which else 0) for i, x in enumerate(s)]))
        self.refused(make(FRAMES, stco=moved(-1, 0)), says="a chunk outside the frames' box")
        self.refused(make(FRAMES, stco=moved(1, 2)), says="a frame outside the frames' box")
        self.refused(make(FRAMES, stco=moved(5000, 2)), says="a frame outside the frames' box")

    def test_the_frames_together_are_no_longer_than_their_box(self):
        whole = b"".join(FRAMES)
        self.refused(make(FRAMES, per_chunk=1, mdat=box(b"mdat", whole[:-1]),
                          stco=lambda s: full(b"stco", numbers(len(s), *[s[0]] * len(s)))), says="more bytes than there are")


if __name__ == "__main__":
    unittest.main()
