"""server/changes.py on a made-up folder standing in for the container's file system.
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v"""

import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))
import changes as C  # noqa: E402


class ChangesTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        for d in ("app", "tmp", "dev/shm", "weights"):
            os.makedirs(os.path.join(self.root, d))
        with open(os.path.join(self.root, "weights", "model.bin"), "w") as f:
            f.write("old")
        old = time.time() - 100
        for here, dirs, files in os.walk(self.root):
            for p in [here] + [os.path.join(here, x) for x in files]:
                os.utime(p, (old, old))
        self.start = time.time() - 10

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_nothing_changed_lists_nothing(self):
        self.assertEqual(C.changed(self.start, self.root), [])

    def test_a_file_written_outside_the_memory_folder_is_listed(self):
        with open(os.path.join(self.root, "app", "decoded.wav"), "w") as f:
            f.write("x")
        self.assertIn(os.path.join(self.root, "app", "decoded.wav"), C.changed(self.start, self.root))

    def test_a_file_written_and_removed_leaves_its_folder_listed(self):
        path = os.path.join(self.root, "tmp", "piece.wav")
        with open(path, "w") as f:
            f.write("x")
        os.remove(path)
        self.assertEqual(C.changed(self.start, self.root), [os.path.join(self.root, "tmp") + "/"])

    def test_the_memory_backed_folder_is_not_watched(self):
        with open(os.path.join(self.root, "dev", "shm", "piece.wav"), "w") as f:
            f.write("x")
        self.assertEqual(C.changed(self.start, self.root), [])

    def test_both_moments_come_from_one_walk(self):
        loaded = time.time() - 5
        with open(os.path.join(self.root, "app", "early.txt"), "w") as f:
            f.write("x")
        os.utime(os.path.join(self.root, "app", "early.txt"), (loaded - 2, loaded - 2))
        os.utime(os.path.join(self.root, "app"), (loaded - 2, loaded - 2))
        since_start, since_loaded = C.changed_since([self.start, loaded], self.root)
        self.assertEqual(since_start, [os.path.join(self.root, "app") + "/", os.path.join(self.root, "app", "early.txt")])
        self.assertEqual(since_loaded, [])

    def test_a_folder_changed_while_loading_shows_again_when_written_into_after(self):
        # A folder already on the list from the start would hide a file written into it and removed later; the
        # list from the end of loading shows that folder as changed.
        loaded = time.time() - 5
        os.utime(os.path.join(self.root, "tmp"), (loaded - 2, loaded - 2))   # changed while loading
        self.assertEqual(C.changed_since([self.start, loaded], self.root),
                         [[os.path.join(self.root, "tmp") + "/"], []])
        path = os.path.join(self.root, "tmp", "piece.wav")                   # then, while transcribing
        with open(path, "w") as f:
            f.write("x")
        os.remove(path)
        since_start, since_loaded = C.changed_since([self.start, loaded], self.root)
        self.assertEqual(since_start, [os.path.join(self.root, "tmp") + "/"])
        self.assertEqual(since_loaded, [os.path.join(self.root, "tmp") + "/"])

    def test_a_moment_not_yet_reached_lists_nothing(self):
        with open(os.path.join(self.root, "app", "x.txt"), "w") as f:
            f.write("x")
        self.assertEqual(C.changed_since([self.start, None], self.root)[1], [])


if __name__ == "__main__":
    unittest.main()
