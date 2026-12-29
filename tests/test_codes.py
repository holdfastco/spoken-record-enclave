"""docs/codes.md held to the server: every refusal code and every log line the server's code names is on the page, and
the page names none the code does not.

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import glob
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TheCodesPage(unittest.TestCase):
    def setUp(self):
        self.source = "".join(open(p).read() for p in glob.glob(os.path.join(ROOT, "server", "*.py")))
        with open(os.path.join(ROOT, "docs", "codes.md")) as f:
            self.page = f.read()

    def test_every_refusal_code_is_on_the_page_and_no_other(self):
        in_code = set(re.findall(r'"((?:ticket|attest|transcribe|later|server|request)\.[a-z_]+)"', self.source))
        on_page = set(re.findall(r"\| `((?:ticket|attest|transcribe|later|server|request)\.[a-z_]+)` \|", self.page))
        self.assertEqual(in_code, on_page)

    def test_every_state_code_is_on_the_page_and_no_other(self):
        in_code = set(re.findall(r'"(state\.[a-z_]+)"', self.source))
        on_page = set(re.findall(r"^\| `(state\.[a-z_]+)` \|", self.page, re.M))
        self.assertEqual(in_code, on_page)
        self.assertEqual(len(in_code), 4)

    def test_every_log_line_is_on_the_page_and_no_other(self):
        in_code = set(re.findall(r'log\("([a-z_]+)"', self.source))
        on_page = set(re.findall(r"^\| `([a-z_]+)` \|", self.page, re.M)) - set(
            re.findall(r"\| `((?:ticket|attest|transcribe|later|server|request)\.[a-z_]+)` \|", self.page))
        self.assertEqual(in_code, on_page)


if __name__ == "__main__":
    unittest.main()
