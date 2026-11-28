"""Files over 2 and 4 GB: sparse, so they take no space.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_large_files.py -v
Environment overrides: UFTP_BIN, UFTP_LARGE_PORT (default 2482).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_LARGE_PORT", "2482"))
GB = 1 << 30


class LargeFileTests(unittest.TestCase):
    mask = None

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT, extra_config={"UMASK": cls.mask})
        cls.addClassCleanup(cls.server.stop)
        cls.server.start()

    def setUp(self):
        self.path = os.path.join(self.server.home, "big")
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.c = FtpControl(PORT, self.server.user, self.server.password, timeout=60)
        self.addCleanup(self.c.close)
        self.assertEqual(self.c.cmd("TYPE I")[0], 200)

    def make(self, size, *marks):
        with open(self.path, "wb") as f:
            try:
                f.truncate(size)
                for offset, text in marks:
                    f.seek(offset)
                    f.write(text)
            except OSError as e:
                self.skipTest("no files of this size here: %s" % e)

    def read(self, offset, length):
        with open(self.path, "rb") as f:
            f.seek(offset)
            return f.read(length)

    def test_size_and_listings(self):
        for size in (2 * GB - 1, 2 * GB, 3 * GB, 4 * GB + 5, 5 * GB + 7):
            with self.subTest(size=size):
                self.make(size)
                self.assertEqual(self.c.cmd("SIZE big")[1].strip(), "213 %d" % size)
                self.assertIn("size=%d;" % size, self.c.cmd("MLST big")[1].lower())
                for command in ("LIST", "MLSD"):
                    code, text = self.c.download(command, self.c.pasv())
                    self.assertEqual(code, 226)
                    self.assertIn(str(size).encode(), text)
                self.assertEqual(self.c.cmd("MDTM big")[0], 213)

    def test_the_end_of_a_download(self):
        size = 5 * GB + 7
        self.make(size, (size - 4, b"tail"), (GB + 3, b"not this"))
        for offset in (size - 4, size - 100000):
            self.assertEqual(self.c.cmd("REST %d" % offset)[0], 350)
            code, data = self.c.download("RETR big", self.c.pasv())
            self.assertEqual((code, len(data), data[-4:]), (226, size - offset, b"tail"))

    def test_an_upload_that_goes_on(self):
        size = 5 * GB + 7
        self.make(size, (GB + 7, b"untouched"))
        data = self.c.pasv()
        self.assertEqual(self.c.cmd("REST %d" % size)[0], 350)
        self.assertEqual(self.c.upload("STOR big", data, b"more"), 226)
        self.assertEqual(os.path.getsize(self.path), size + 4)
        self.assertEqual(self.read(size, 4), b"more")
        self.assertEqual(self.read(GB + 7, 9), b"untouched")            # where a 32 bit offset would be
        self.assertEqual(self.c.upload("APPE big", self.c.pasv(), b"end"), 226)
        self.assertEqual(self.read(size, 10), b"moreend")

    def test_a_new_file_that_grows_over_4_gb(self):
        self.assertEqual(self.c.upload("STOR big", self.c.pasv(), b"start"), 226)
        os.truncate(self.path, 4 * GB - 3)
        self.assertEqual(self.c.upload("APPE big", self.c.pasv(), b"0123456789"), 226)
        self.assertEqual(os.path.getsize(self.path), 4 * GB + 7)
        self.assertEqual(self.read(4 * GB - 3, 10), b"0123456789")
        self.assertEqual(self.read(0, 5), b"start")

    def test_offsets_that_are_not_possible(self):
        self.make(10, (0, b"0123456789"))
        data = self.c.pasv()
        code_of_rest, _ = self.c.cmd("REST 999999999999999999")
        self.assertIn(code_of_rest, (350, 554))
        code = self.c.upload("STOR big", data, b"x")
        if code == 226:
            size = os.path.getsize(self.path)
            if code_of_rest == 350:                                     # some file systems (tmpfs) have files of this size
                self.assertEqual((size, self.read(0, 10)), (10 ** 18, b"0123456789"))
            else:
                self.assertEqual((size, self.read(0, 10)), (1, b"x"))   # the REST was refused: a new file
        else:
            self.assertEqual(code, 451)
            self.assertEqual(self.read(0, 10), b"0123456789")
        for offset in ("-1", "1x", "", "1" * 19):
            self.assertEqual(self.c.cmd("REST " + offset)[0], 501)


class WithUmaskTests(LargeFileTests):
    mask = "027"


if __name__ == "__main__":
    unittest.main()
