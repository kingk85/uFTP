"""A listing whose data connection is closed by the client is answered 426 and the session goes on.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_interrupted_listing.py -v
Environment overrides: UFTP_BIN, UFTP_INTERRUPTED_LISTING_PORT (default 2378).
"""

import os
import re
import socket
import struct
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_INTERRUPTED_LISTING_PORT", "2378"))
FILES = 20000                           # with long names: more than the buffers of a connection take
COMMANDS = ("LIST", "LIST -a", "NLST", "MLSD")


class InterruptedListingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT)
        cls.addClassCleanup(cls.server.stop)
        cls.server.start()
        os.mkdir(os.path.join(cls.server.home, "many"))
        os.mkdir(os.path.join(cls.server.home, "few"))
        for i in range(FILES):
            open(os.path.join(cls.server.home, "many", "n" * 200 + "%06d" % i), "w").close()
        open(os.path.join(cls.server.home, "few", "one"), "w").close()

    def client(self, tls):
        c = FtpControl(PORT, self.server.user, self.server.password, login=False, timeout=30)
        self.addCleanup(c.close)
        if tls:
            try:
                c.start_tls()
            except AssertionError as e:
                self.skipTest("no TLS in this build: %s" % e)
        c.login()
        if tls:
            self.assertEqual(c.cmd("PBSZ 0")[0], 200)
            self.assertEqual(c.cmd("PROT P")[0], 200)
        return c

    def data(self, c, tls):
        _, text = c.cmd("EPSV")
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        raw.settimeout(30)
        raw.connect((HOST, int(re.search(r"\(\|\|\|(\d+)\|\)", text).group(1))))
        return c.data_tls(raw=raw) if tls else raw

    def names(self, c, tls):
        data = self.data(c, tls)
        self.assertEqual(c.cmd("NLST few")[0], 150)
        text = b""
        while True:
            part = data.recv(4096)
            if not part:
                break
            text += part
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        return text

    def check(self, tls, reset):
        c = self.client(tls)
        for command in COMMANDS:
            with self.subTest(command=command):
                data = self.data(c, tls)
                self.assertEqual(c.cmd(command + " many")[0], 150)
                data.recv(100)
                time.sleep(0.2)
                if reset:
                    data.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                data.close()
                self.assertEqual(c.read_reply()[0], 426)
                self.assertEqual(c.cmd("NOOP")[0], 200)          # the replies are in step
                self.assertEqual(self.names(c, tls), b"few/one\r\n")
        self.assertEqual(c.cmd("QUIT")[0], 221)

    def test_the_client_closes(self):
        self.check(False, False)

    def test_the_client_resets(self):
        self.check(False, True)

    def test_a_tls_client_closes(self):
        self.check(True, False)

    def test_a_tls_client_resets(self):
        self.check(True, True)

    def test_the_commands_sent_meanwhile_are_answered(self):
        c = self.client(False)
        data = self.data(c, False)
        c.send("LIST many\r\nNOOP\r\nPWD")
        data.recv(100)
        time.sleep(0.2)
        data.close()
        self.assertEqual([c.read_reply()[0] for _ in range(4)], [150, 200, 257, 426])
        self.assertEqual(self.names(c, False), b"few/one\r\n")

    def test_the_control_connection_goes_away_too(self):
        for reset in (False, True):
            c = self.client(False)
            data = self.data(c, False)
            self.assertEqual(c.cmd("LIST many")[0], 150)
            data.recv(100)
            for s in (c.sock, data):
                if reset:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
            data.close()
        time.sleep(2)
        self.assertTrue(self.server.is_running())
        self.assertLess(len(os.listdir("/proc/%d/task" % self.server.process.pid)), 5)
        self.assertEqual(self.names(self.client(False), False), b"few/one\r\n")


if __name__ == "__main__":
    unittest.main()
