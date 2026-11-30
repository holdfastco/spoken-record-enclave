"""server/memory.py on made-up /proc files: the three figures read, the highest of each kept, and a figure that
cannot be read left empty and counted.
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))
import memory as M  # noqa: E402


class MemoryTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.status = os.path.join(self.d, "status")
        self.meminfo = os.path.join(self.d, "meminfo")
        self.write(hwm=2048, total=16 * 1024 * 1024, available=12 * 1024 * 1024)

    def tearDown(self):
        shutil.rmtree(self.d)

    def write(self, hwm, total, available):
        with open(self.status, "w") as f:
            f.write(f"Name:\tpython\nVmPeak:\t 9999999 kB\nVmHWM:\t {hwm} kB\nVmRSS:\t 1000 kB\n")
        with open(self.meminfo, "w") as f:
            f.write(f"MemTotal:       {total} kB\nMemFree:        1 kB\nMemAvailable:   {available} kB\n")

    def test_the_figures_are_read_in_mib(self):
        p = M.Peaks(self.status, self.meminfo, self.d)
        now = p.sample()
        self.assertEqual(now["process_mib"], 2.0)
        self.assertEqual(now["machine_mib"], 4096.0)
        self.assertIsNotNone(now["folder_mib"])
        self.assertIsNotNone(p.report()["folder_size_mib"])

    def test_the_highest_of_each_is_kept(self):
        p = M.Peaks(self.status, self.meminfo, self.d)
        p.sample()
        self.write(hwm=4096, total=16 * 1024 * 1024, available=14 * 1024 * 1024)
        p.sample()
        r = p.report()
        self.assertEqual(r["peak"]["process_mib"], 4.0)
        self.assertEqual(r["peak"]["machine_mib"], 4096.0)    # the first reading was the higher
        self.assertEqual(r["last"]["machine_mib"], 2048.0)
        self.assertEqual(r["samples"], 2)

    def test_a_figure_that_cannot_be_read_is_left_empty_and_counted(self):
        os.remove(self.status)
        p = M.Peaks(self.status, self.meminfo, self.d)
        now = p.sample()
        self.assertIsNone(now["process_mib"])
        self.assertIsNone(p.report()["peak"]["process_mib"])
        self.assertEqual(p.report()["unread"], 1)
        self.assertEqual(now["machine_mib"], 4096.0)


if __name__ == "__main__":
    unittest.main()
