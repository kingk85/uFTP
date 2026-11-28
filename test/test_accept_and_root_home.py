"""No free descriptors, many connections, and the permissions with HOME = /.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_accept_and_root_home.py -v
Environment overrides: UFTP_BIN, UFTP_ACCEPT_PORT (default 2335).
"""

import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402
from test_review_findings import other_owner  # noqa: E402

PORT = int(os.environ.get("UFTP_ACCEPT_PORT", "2335"))
NEW_NAME = "/uftp-test-must-not-exist"


@unittest.skipIf(other_owner() is None, "no other account (nobody) to configure as owner")
class RootHomeTests(unittest.TestCase):
    """The user is "nobody", who can not write in /."""

    @classmethod
    def setUpClass(cls):
        owner = other_owner()
        cls.server = UFTPTestServer(port=PORT, extra_config={"HOME_0": "/", "USER_NAME_OWNER_0": owner[0], "GROUP_NAME_OWNER_0": owner[1]})
        cls.server.start()
        os.chmod(cls.server.workdir, 0o755)
        cls.open_directory = os.path.join(cls.server.workdir, "open")
        os.mkdir(cls.open_directory)
        os.chmod(cls.open_directory, 0o777)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        self.c = FtpControl(PORT, self.server.user, self.server.password, timeout=10)
        self.addCleanup(self.c.close)

    def test_stor_and_appe_in_the_root(self):
        for command in ("STOR", "APPE"):
            data = self.c.pasv()
            self.addCleanup(data.close)
            code, text = self.c.cmd(f"{command} {NEW_NAME}")
            self.assertEqual(code, 550, text)
        self.assertFalse(os.path.exists(NEW_NAME))

    def test_mkd_in_the_root(self):
        code, text = self.c.cmd(f"MKD {NEW_NAME}")
        self.assertEqual(code, 550, text)
        self.assertIn("no permition", text)             # refused by the check, not by the system

    def test_rnto_in_the_root(self):
        path = os.path.join(self.open_directory, "f")
        open(path, "w").close()
        os.chmod(path, 0o666)
        self.assertEqual(self.c.cmd(f"RNFR {path}")[0], 350)
        code, text = self.c.cmd(f"RNTO {NEW_NAME}")
        self.assertEqual(code, 550, text)
        self.assertTrue(os.path.exists(path))

    def test_where_the_user_can_write_it_still_works(self):
        self.assertEqual(self.c.upload(f"STOR {self.open_directory}/new", self.c.pasv(), b"x"), 226)
        self.assertEqual(self.c.cmd(f"MKD {self.open_directory}/dir")[0], 257)

    def test_the_root_can_still_be_read(self):
        self.assertEqual(self.c.download("LIST /", self.c.pasv())[0], 226)
        self.assertEqual(self.c.cmd("CWD /")[0], 250)


class NoDescriptorsTests(unittest.TestCase):
    LIMIT = 40

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-limit-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        wrapper = os.path.join(self.work, "uftp-limited.sh")
        with open(wrapper, "w") as f:
            f.write("#!/bin/sh\nulimit -n %d\nexec %s\n" % (self.LIMIT, os.path.abspath(DEFAULT_BIN)))
        os.chmod(wrapper, 0o755)
        self.server = UFTPTestServer(port=PORT + 1, binary=wrapper, max_connections=200, max_per_ip=0)
        self.addCleanup(self.server.stop)
        self.server.start()

    def cpu_seconds(self):
        with open("/proc/%d/stat" % self.server.process.pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def test_the_clients_are_served_and_the_server_recovers(self):
        c = FtpControl(PORT + 1, self.server.user, self.server.password, timeout=5)
        self.addCleanup(c.close)
        held = []
        for _ in range(self.LIMIT + 20):
            s = socket.create_connection((HOST, PORT + 1), timeout=5)
            self.addCleanup(s.close)
            held.append(s)
        time.sleep(0.5)
        before, start = self.cpu_seconds(), time.monotonic()
        for _ in range(20):
            self.assertEqual(c.cmd("NOOP")[0], 200)
            time.sleep(0.1)
        self.assertLess((self.cpu_seconds() - before) / (time.monotonic() - start), 0.6, "the server is spinning")
        for s in held:
            s.close()
        time.sleep(1)
        again = FtpControl(PORT + 1, self.server.user, self.server.password, timeout=5)
        self.addCleanup(again.close)
        self.assertEqual(again.download("LIST", again.pasv())[0], 226)
        self.assertEqual(c.cmd("NOOP")[0], 200)


class FloodTests(unittest.TestCase):
    def test_a_client_is_served_while_many_connect(self):
        server = UFTPTestServer(port=PORT + 2, max_connections=3000, max_per_ip=0)
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(PORT + 2, server.user, server.password, timeout=10)
        self.addCleanup(c.close)
        stop = threading.Event()

        held = []                                       # the connections stay open: they are waiting to be accepted together

        def flood():
            while not stop.is_set() and len(held) < 900:
                try:
                    held.append(socket.create_connection((HOST, PORT + 2), timeout=5))
                except OSError:
                    pass

        threads = [threading.Thread(target=flood, daemon=True) for _ in range(6)]
        for t in threads:
            t.start()
        worst, end = 0, time.monotonic() + 3
        while time.monotonic() < end:
            start = time.monotonic()
            self.assertEqual(c.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - start)
        stop.set()
        for t in threads:
            t.join()
        for s in held:
            s.close()
        self.assertLess(worst, 0.5)


if __name__ == "__main__":
    unittest.main()
