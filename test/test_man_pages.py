"""The manual pages: every option of the server is there, with its default.

  python3 test/test_man_pages.py -v
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PAGES = ("uFTP.8", "uftpctl.8", "uftpd.cfg.5")


def read(*names):
    with open(os.path.join(ROOT, *names)) as f:
        return f.read()


class ManPagesTests(unittest.TestCase):
    def test_every_option_is_there(self):
        whole = read("library", "configRead.c")
        source = whole[whole.index("static int isKnownParameter"):]
        options = re.search(r"options\[\] = \{(.*?)\};", source, re.S).group(1)
        users = re.search(r"ofAUser\[\] = \{(.*?)\};", whole, re.S).group(1)
        known = set(re.findall(r'"(\w+)"', options)) | {name + "_n" for name in re.findall(r'"(\w+)"', users)}
        told = set(re.findall(r"^\.BR (\w+)(?: \"|$)", read("man", "uftpd.cfg.5").replace("\\-", "-"), re.M)) - {"uftpctl", "uFTP"}
        self.assertEqual(known - told, set())
        self.assertEqual(told - known, set())
        page = read("man", "uftpd.cfg.5")
        for name in ("SITE_COMMAND_", "SITE_COMMAND_OUTPUT_DIR_"):               # one for each script: the name is in italics
            self.assertIn(".BI %s name" % name.replace("-", "\\-"), page)

    def test_the_file_is_the_one_of_the_script(self):
        work = tempfile.mkdtemp(prefix="uftp-man-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        shutil.copy(os.path.join(ROOT, "man", "make_cfg.py"), work)
        subprocess.run(["python3", os.path.join(work, "make_cfg.py")], check=True)
        with open(os.path.join(work, "uftpd.cfg.5")) as f:
            self.assertEqual(f.read(), read("man", "uftpd.cfg.5"))

    def test_the_options_of_the_programs(self):
        page = read("man", "uFTP.8").replace("\\-", "-")
        for option in re.findall(r'_OPTION "(--[\w-]+)"', read("uFTP.c")):
            self.assertIn(option, page)
        page = read("man", "uftpctl.8").replace("\\-", "-")
        for command in ("status", "who", "kick", "kick-user", "reload", "adduser", "passwd", "--socket", "--config", "--file"):
            self.assertIn(command, page)

    def test_groff_has_nothing_to_say(self):
        if shutil.which("groff") is None:
            self.skipTest("no groff")
        for name in PAGES:
            r = subprocess.run(["groff", "-man", "-Tutf8", "-ww", "-z", os.path.join(ROOT, "man", name)], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stderr), (0, ""), name)


if __name__ == "__main__":
    unittest.main()
