"""RNTO comes right after RNFR.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_rename_sequence.py -v
Environment overrides: UFTP_BIN, UFTP_RENAME_PORT (default 2459).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_RENAME_PORT", "2459"))


class RenameSequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT)
        cls.addClassCleanup(cls.server.stop)
        cls.server.start()
        os.mkdir(os.path.join(cls.server.home, "d"))

    def setUp(self):
        self.path = os.path.join(self.server.home, "f")
        with open(self.path, "w") as f:
            f.write("x")
        if os.path.exists(self.path + "2"):
            os.unlink(self.path + "2")
        self.c = FtpControl(PORT, self.server.user, self.server.password, timeout=20)
        self.addCleanup(self.c.close)

    def moved(self):
        return os.path.exists(self.path + "2") and not os.path.exists(self.path)

    def test_right_after(self):
        self.assertEqual(self.c.cmd("RNFR f")[0], 350)
        self.assertEqual(self.c.cmd("RNTO f2")[0], 250)
        self.assertTrue(self.moved())
        self.assertEqual(self.c.cmd("RNTO f3")[0], 503)

    def test_in_one_packet(self):
        self.c.send("RNFR f\r\nRNTO f2\r\nPWD")
        self.assertEqual([self.c.read_reply()[0] for _ in range(3)], [350, 250, 257])
        self.assertTrue(self.moved())

    def test_noop_and_stat_in_between(self):
        self.assertEqual(self.c.cmd("RNFR f")[0], 350)
        self.assertEqual(self.c.cmd("NOOP")[0], 200)
        self.assertEqual(self.c.cmd("STAT")[0], 211)
        self.assertEqual(self.c.cmd("STAT d")[0], 213)           # it runs in a thread
        self.assertEqual(self.c.cmd("RNTO f2")[0], 250)
        self.assertTrue(self.moved())

    def test_any_other_command_forgets_it(self):
        for command in ("PWD", "CWD /", "CWD d", "TYPE I", "SIZE f", "PASV", "MKD x", "RMD x", "SYST", "FEAT", "REST 0", "ABOR", "UNKNOWN", "X" * 5000, "RNFR missing",
                        "SITE CHMOD 644 f", "HASH f"):
            with self.subTest(command=command[:20]):
                c = FtpControl(PORT, self.server.user, self.server.password, timeout=20)
                self.addCleanup(c.close)
                self.assertEqual(c.cmd("RNFR /f")[0], 350)
                c.cmd(command)
                self.assertEqual(c.cmd("RNTO /f2")[0], 503)
                self.assertFalse(self.moved())

    def test_the_last_rnfr_counts(self):
        self.assertEqual(self.c.cmd("RNFR d")[0], 350)
        self.assertEqual(self.c.cmd("RNFR f")[0], 350)
        self.assertEqual(self.c.cmd("RNTO f2")[0], 250)
        self.assertTrue(self.moved())

    def test_a_refused_rnto_ends_it(self):
        self.assertEqual(self.c.cmd("RNFR f")[0], 350)
        self.assertGreaterEqual(self.c.cmd("RNTO missing/f2")[0], 500)
        self.assertEqual(self.c.cmd("RNTO f2")[0], 503)


if __name__ == "__main__":
    unittest.main()
