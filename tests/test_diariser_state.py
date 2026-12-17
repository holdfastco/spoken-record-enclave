"""The diariser's state of version 1, read by diariser_state.read with no model and no library but struct and math: each
row of its table of refusals by its own code, a state of each length it takes, a state that holds a serialised Python
object refused without being loaded, and the version held to the model, the library and the settings it was measured
with (STORY-0266 FR-5; SPRINT-0040's voices' addendum, 3.1 and 3.2).

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import ast
import io
import os
import pickle
import re
import struct
import unittest
import zipfile

from support import DS, ROOT, a_state

FLAG = {"loaded": False}


class Loud:
    """An object that, if it were ever unpickled, would set the flag."""

    def __reduce__(self):
        return (FLAG.__setitem__, ("loaded", True))


def npz_with_a_pickled_object():
    """A .npz, built by hand with no numpy, whose one array is of Python objects: a pickle of Loud."""
    payload = pickle.dumps([Loud()])
    header = "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    header += " " * (63 - (10 + len(header)) % 64) + "\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header.encode() + payload
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("spkcache.npy", npy)
    return out.getvalue()


def at(state, offset, value):
    return state[:offset] + value + state[offset + len(value):]


class TheLayout(unittest.TestCase):
    def test_the_sizes_are_the_addendums(self):
        self.assertEqual((DS.FIXED, DS.LONGEST, DS.FRAME, DS.HEADER), (551_178, 634_378, 2_080, 10))

    def test_a_state_of_each_length_is_read_back_as_written(self):
        for f in range(DS.FIFO_MAX + 1):
            state = a_state(fifo_frames=f, value=0.25, silent=f * 3)
            self.assertEqual(len(state), 551_178 + 2_080 * f)
            parts = DS.read(state)
            self.assertEqual((parts["fifo_frames"], parts["silent_frames"]), (f, f * 3))
            self.assertEqual(len(parts["fifo"]), f * 2048)
            self.assertEqual(len(parts["cache"]), 540_672)

    def test_the_bytes_are_in_the_order_of_the_table(self):
        state = a_state(fifo_frames=1)
        self.assertEqual(state[:2], b"\x01\x01")
        self.assertEqual(struct.unpack(">Q", state[2:10])[0], 7)
        self.assertEqual(struct.unpack_from("<f", state, 10)[0], 0.5)


class Refusals(unittest.TestCase):
    def assert_refused(self, data, code, name):
        with self.assertRaises(DS.Refused, msg=name) as caught:
            DS.read(data)
        self.assertEqual(caught.exception.code, code, name)

    def test_each_row_of_the_table_by_its_own_code(self):
        good = a_state(fifo_frames=2)
        nan, inf, big = struct.pack("<f", float("nan")), struct.pack("<f", float("inf")), struct.pack("<f", 3e38)
        preds = DS.HEADER + DS.CACHE
        fifo_preds = DS.HEADER + DS.CACHE + DS.CACHE_PREDS + 2 * DS.DIM * 4
        cases = [
            (b"", "state.bad_length", "empty"),
            (good[:9], "state.bad_length", "nine bytes"),
            (a_state(fifo_frames=40) + b"\x00", "state.bad_length", "one byte more than the longest"),
            (b"\x02" + good[1:], "state.bad_version", "version 2"),
            (b"\x00" + good[1:], "state.bad_version", "version 0"),
            (good[:1] + bytes([41]) + good[2:], "state.bad_number", "a buffer of 41 frames"),
            (good[:1] + bytes([3]) + good[2:], "state.bad_length", "a buffer said to be 3 frames that is 2"),
            (good[:-1], "state.bad_length", "one byte short"),
            (good + b"\x00", "state.bad_length", "one byte long"),
            (at(good, 2, struct.pack(">Q", 2**31)), "state.bad_number", "too many silent frames"),
            (at(good, 10, nan), "state.bad_number", "a cache number that is not a number"),
            (at(good, 10, inf), "state.bad_number", "an infinite cache number"),
            (at(good, len(good) - 4, inf), "state.bad_number", "an infinite mean"),
            (at(good, preds, struct.pack("<f", 1.5)), "state.bad_number", "a cache prediction over 1"),
            (at(good, fifo_preds, struct.pack("<f", -0.1)), "state.bad_number", "a buffer prediction below 0"),
        ]
        for data, code, name in cases:
            self.assert_refused(data, code, name)
        DS.read(at(good, 10, big))   # a large finite number is a number; what the diariser makes of it is 3.2's

    def test_the_same_arrays_as_64_bit_floats_are_the_wrong_length(self):
        f64 = lambda n: struct.pack("<d", 0.5) * n  # noqa: E731
        data = (bytes([1, 0]) + struct.pack(">Q", 7) + f64(DS.CACHE_FRAMES * DS.DIM) + f64(DS.CACHE_FRAMES * DS.SPEAKERS)
                + f64(DS.DIM))
        self.assert_refused(data, "state.bad_length", "64-bit floats")

    def test_a_serialised_python_object_is_refused_and_never_loaded(self):
        for name, data in (("a pickle", pickle.dumps([Loud()])), ("a .npz holding a pickled object", npz_with_a_pickled_object()),
                           ("a pickle as long as a state", pickle.dumps([Loud()]).ljust(DS.FIXED, b"."))):
            with self.assertRaises(DS.Refused, msg=name) as caught:
                DS.read(data)
            self.assertIn(caught.exception.code, ("state.bad_length", "state.bad_version"), name)
        self.assertFalse(FLAG["loaded"], "a serialised object was loaded")

    def test_write_refuses_what_read_would(self):
        floats = lambda n, v=0.5: struct.pack("<f", v) * n  # noqa: E731
        whole = (floats(DS.CACHE_FRAMES * DS.DIM), floats(DS.CACHE_FRAMES * DS.SPEAKERS), b"", b"", floats(DS.DIM))
        with self.assertRaises(DS.Refused):
            DS.write(0, whole[0], floats(DS.CACHE_FRAMES * DS.SPEAKERS, 2.0), *whole[2:])
        with self.assertRaises(ValueError):
            DS.write(0, whole[0][:-4], *whole[1:])
        with self.assertRaises(ValueError):
            DS.write(-1, *whole)
        with self.assertRaises(ValueError):
            DS.write(0, whole[0], whole[1], floats(41 * DS.DIM), floats(41 * DS.SPEAKERS), whole[4])


class TheReadersSource(unittest.TestCase):
    def test_it_imports_struct_and_math_and_nothing_else(self):
        with open(os.path.join(ROOT, "server", "diariser_state.py")) as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, ("eval", "exec", "__import__", "compile", "open"))
        self.assertEqual(imported, {"struct", "math"})


class TheVersion(unittest.TestCase):
    """Version 1 was measured with one NeMo, one model and four settings: an image with any other fails here until the
    version is raised and measured again."""

    def read(self, *path):
        with open(os.path.join(ROOT, *path)) as f:
            return f.read()

    def test_the_nemo_commit_is_requirements_ins(self):
        commits = re.findall(r"^nemo-toolkit\[asr\] @ \S+/([0-9a-f]{40})\.tar\.gz$", self.read("requirements.in"), re.M)
        self.assertEqual(commits, [DS.NEMO_COMMIT])

    def test_the_weights_are_weights_locks(self):
        found = re.findall(r"^([0-9a-f]{64})  nvidia--Nemotron-3-Diarization/Nemotron-3-Diarization\.nemo$",
                           self.read("weights.lock"), re.M)
        self.assertEqual(found, [DS.WEIGHTS_SHA256])

    def test_the_settings_are_the_diarisers(self):
        found = {k: int(v) for k, v in re.findall(r"^\s+m\.([a-z_]+) = (\d+)$", self.read("server", "pipelines", "nemotron.py"), re.M)}
        self.assertEqual(found, DS.SETTINGS)
        self.assertEqual(DS.FIFO_MAX, DS.SETTINGS["fifo_len"])


if __name__ == "__main__":
    unittest.main()
