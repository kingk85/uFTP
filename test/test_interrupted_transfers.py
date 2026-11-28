"""A transfer that is interrupted leaves a line in the log, one in the xferlog, and counts as failed.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_interrupted_transfers.py -v
Environment overrides: UFTP_BIN, UFTP_INTERRUPTED_PORT (default 2485).
"""

import os
import re
import socket
import struct
import sys
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_INTERRUPTED_PORT", "2485"))


class InterruptedTransfersTests(unittest.TestCase):
    def setUp(self):
        self.server = UFTPTestServer(port=PORT, extra_config={"MAXIMUM_LOG_FILES": 2, "XFERLOG_FILE": "{workdir}/xfer", "HEALTH_PORT": PORT + 1})
        self.addCleanup(self.server.stop)
        self.server.start()
        with open(os.path.join(self.server.home, "big"), "wb") as f:
            f.truncate(500 << 20)
        with open(os.path.join(self.server.home, "small"), "wb") as f:
            f.write(b"x" * 3000)

    def client(self, tls=False):
        c = FtpControl(PORT, self.server.user, self.server.password, login=False, timeout=20)
        self.addCleanup(c.close)
        if tls:
            try:
                c.start_tls()
            except AssertionError as e:
                self.skipTest("no TLS in this build: %s" % e)
        c.login()
        if tls:
            c.cmd("PBSZ 0")
            c.cmd("PROT P")
        return c

    def lines(self, word="interrupted after"):
        return [line for line in self.server.log_folder_text().splitlines() if word in line]

    def xfer(self):
        path = os.path.join(self.server.workdir, "xfer")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def until(self, check, seconds=5):
        deadline = time.monotonic() + seconds
        while not check() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(check())

    def failed(self, direction):
        text = urllib.request.urlopen("http://%s:%d/metrics" % (HOST, PORT + 1), timeout=5).read().decode()
        return int(re.search(r'uftp_transfers_total\{direction="%s",result="failed"\} (\d+)' % direction, text).group(1))

    def check(self, command, end, tls=False):
        c = self.client(tls)
        data = c.pasv()
        if tls:
            data = c.data_tls(raw=data)
        self.assertEqual(c.cmd(command)[0], 150)
        if command.startswith("RETR"):
            data.recv(1000)
        else:
            data.sendall(b"y" * 50000)
        time.sleep(0.3)
        end(c)
        self.until(lambda: len(self.lines()) == 1)
        match = re.search(r"(\w{4}) (\S+) interrupted after (\d+) bytes", self.lines()[0])
        self.assertEqual(match.group(1), command[:4])
        self.assertTrue(match.group(2).endswith("/" + command[5:]))
        count = int(match.group(3))
        if command.startswith("RETR"):
            self.assertGreater(count, 0)
        else:
            self.assertEqual(count, 50000)
        self.until(lambda: len(self.xfer()) == 1)
        fields = self.xfer()[0].split()
        self.assertEqual(int(fields[7]), count)
        self.assertEqual((fields[8], fields[-1]), ("/" + command[5:], "i"))
        self.assertEqual(self.failed("download" if command.startswith("RETR") else "upload"), 1)
        data.close()
        return c

    def test_abor(self):
        def end(c):
            self.assertEqual(c.cmd("ABOR")[0], 426)
            self.assertEqual(c.read_reply()[0], 226)
        self.check("RETR big", end)

    def test_abor_of_an_upload(self):
        self.check("STOR up", lambda c: c.send("ABOR"))

    def test_abor_of_an_append(self):
        self.check("APPE ap", lambda c: c.send("ABOR"))

    def test_abor_over_tls(self):
        self.check("RETR big", lambda c: c.send("ABOR"), tls=True)

    def test_a_new_pasv(self):
        self.check("RETR big", lambda c: c.send("PASV"))

    def test_user(self):
        self.check("RETR big", lambda c: c.send("USER x"))

    def test_the_client_goes_away(self):
        def end(c):
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
        self.check("STOR up", end)

    def test_before_it_begins(self):
        """The data connection of TLS is open, the handshake is not done."""
        c = self.client(tls=True)
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        c.send("ABOR")
        self.until(lambda: len(self.lines()) == 1)
        self.assertIn("interrupted after 0 bytes", self.lines()[0])
        data.close()

    # ---- one line, not two ---------------------------------------------------
    def test_the_others_have_one_line(self):
        c = self.client()
        self.assertEqual(c.download("RETR small", c.pasv())[0], 226)
        self.assertEqual(c.upload("STOR up", c.pasv(), b"abc"), 226)
        self.assertEqual(c.download("LIST", c.pasv())[0], 226)
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        data.close()
        self.assertEqual(c.read_reply()[0], 426)                        # its data connection: failed, not interrupted
        data = c.pasv()
        self.assertEqual(c.cmd("STOR missing/up")[0] // 100, 4)
        c.cmd("ABOR")
        data.close()
        time.sleep(0.5)
        self.assertEqual(self.lines(), [])
        self.assertEqual(len(self.xfer()), 3)

    def test_an_abor_with_nothing_to_stop(self):
        c = self.client()
        c.cmd("ABOR")
        data = c.pasv()
        c.send("ABOR")
        data.close()
        time.sleep(0.5)
        self.assertEqual(self.lines(), [])
        self.assertEqual(self.xfer(), [])

    def test_at_any_moment(self):
        """Small files and an ABOR that comes at once: each transfer has one line, whichever it is."""
        c = self.client()
        given = 0
        for i in range(150):
            data = c.pasv()
            c.send("RETR small\r\n" + ("NOOP\r\n" * (i % 4)) + "ABOR\r\nPWD")
            while True:
                code = c.read_reply()[0]
                given += (code == 150)
                if code == 257:
                    break
            data.close()
            c.send("SITE SYNC")
            while c.read_reply()[0] < 500:
                pass
        self.until(lambda: len(self.xfer()) >= given)
        time.sleep(0.3)
        self.assertEqual(len(self.xfer()), given)
        told = len(re.findall(r"RETR \S*/small(?:: 3000 bytes sent| interrupted after \d+ bytes| failed)", self.server.log_folder_text()))
        self.assertEqual(told, given)


if __name__ == "__main__":
    unittest.main()
