"""HASH and STAT when too many slow commands are in progress.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_slow_jobs_full.py -v
Environment overrides: UFTP_BIN, UFTP_SLOW_FULL_PORT (default 2388).
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_SLOW_FULL_PORT", "2388"))
PLACES = 32                             # SLOW_JOBS_MAX


class SlowJobsFullTests(unittest.TestCase):
    def test_the_command_is_refused_and_the_others_are_served(self):
        server = UFTPTestServer(port=PORT, max_connections=80, max_per_ip=80, extra_config={"HASH_MAX_SIZE_MB": 2000})
        self.addCleanup(server.stop)
        server.start()
        for i in range(PLACES):                                  # a file each: the checksums are not in the cache
            with open(os.path.join(server.home, "big%d" % i), "wb") as f:
                f.truncate(250 << 20)
        with open(os.path.join(server.home, "small"), "wb") as f:
            f.write(b"abc")
        clients = []
        for _ in range(PLACES + 2):
            c = FtpControl(PORT, server.user, server.password, timeout=120)
            self.addCleanup(c.close)
            clients.append(c)
        busy, extra, other = clients[:PLACES], clients[PLACES], clients[PLACES + 1]
        for i, c in enumerate(busy):
            c.send("HASH big%d" % i)
        time.sleep(0.2)

        for command in ("HASH small", "XMD5 small", "XCRC small", "XSHA1 small", "XSHA256 small", "STAT /"):
            start = time.monotonic()
            code, text = extra.cmd(command)
            self.assertEqual(code, 450, "%s: %s" % (command, text))
            self.assertLess(time.monotonic() - start, 1)
        # what is not slow is done as always, and the replies stay in step
        for command, code in (("NOOP", 200), ("STAT", 211), ("SIZE small", 213), ("PWD", 257), ("MDTM small", 213)):
            self.assertEqual(other.cmd(command)[0], code, command)
        extra.send("HASH small\r\nNOOP\r\nSTAT /\r\nPWD")
        self.assertEqual([extra.read_reply()[0] for _ in range(4)], [450, 200, 450, 257])
        self.assertEqual(other.download("LIST", other.pasv())[0], 226)

        self.assertEqual({c.read_reply()[0] for c in busy}, {213})
        self.assertEqual(extra.cmd("HASH small")[0], 213)        # it tries again, and there is room
        self.assertEqual(extra.cmd("STAT /")[0], 213)


if __name__ == "__main__":
    unittest.main()
