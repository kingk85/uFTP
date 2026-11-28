"""PROT in the middle of a transfer is for the next data connection.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_prot_during_transfer.py -v
Environment overrides: UFTP_BIN, UFTP_PROT_PORT (default 2488).
"""

import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_PROT_PORT", "2488"))
MARK = b"NOT-IN-CLEAR-TEXT-"
BIG = MARK * 1000000                                    # more than the buffers of a connection take


class ProtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT)
        cls.addClassCleanup(cls.server.stop)
        cls.server.start()
        probe = FtpControl(PORT, login=False)
        code = probe.cmd("AUTH TLS")[0]
        probe.close()
        if code != 234:
            raise unittest.SkipTest("no TLS in this build")
        with open(os.path.join(cls.server.home, "big"), "wb") as f:
            f.write(BIG)
        with open(os.path.join(cls.server.home, "small"), "wb") as f:
            f.write(b"content")
        os.mkdir(os.path.join(cls.server.home, "many"))
        for i in range(8000):
            open(os.path.join(cls.server.home, "many", "NOT-IN-CLEAR-TEXT-" + "n" * 180 + str(i)), "w").close()

    def client(self, level="P"):
        c = FtpControl(PORT, self.server.user, self.server.password, login=False, timeout=20)
        self.addCleanup(c.close)
        c.start_tls()
        c.login()
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.prot(c, level)
        return c

    def prot(self, c, level):
        self.assertEqual(c.cmd("PROT " + level)[0], 200)

    def wrap(self, c, raw):
        data = c.data_tls(raw=raw)
        self.addCleanup(data.close)
        return data

    def read(self, data):
        content = b""
        while True:
            part = data.recv(65536)
            if not part:
                return content
            content += part

    def get(self, c, tls):
        raw = c.pasv()
        data = self.wrap(c, raw) if tls else raw
        self.assertEqual(c.cmd("RETR small")[0], 150)
        self.assertEqual(self.read(data), b"content")
        data.close()
        self.assertEqual(c.read_reply()[0], 226)

    # ---- in the middle of a transfer ----------------------------------------
    def test_the_rest_of_a_download_is_not_in_clear_text(self):
        c = self.client()
        data = self.wrap(c, c.pasv())
        self.assertEqual(c.cmd("RETR big")[0], 150)
        start = data.recv(1000)
        self.prot(c, "C")
        self.assertEqual(start + self.read(data), BIG)                  # all of it over TLS
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        self.get(c, False)                                              # and the next one as PROT said

    def test_nothing_on_the_wire(self):
        c = self.client()
        raw = c.pasv()
        data = self.wrap(c, raw)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        data.recv(1000)
        self.prot(c, "C")
        with socket.socket(fileno=os.dup(data.fileno())) as wire:
            wire.settimeout(10)
            seen = b""
            while len(seen) < len(BIG) // 2:
                part = wire.recv(65536)
                if not part:
                    break
                seen += part
        self.assertGreater(len(seen), len(BIG) // 4)
        self.assertNotIn(MARK, seen)

    def test_a_listing(self):
        for command in ("LIST many", "NLST many", "MLSD many"):
            c = self.client()
            data = self.wrap(c, c.pasv())
            self.assertEqual(c.cmd(command)[0], 150)
            start = data.recv(100)
            self.prot(c, "C")
            self.assertEqual((start + self.read(data)).count(MARK), 8000, command)
            data.close()
            self.assertEqual(c.read_reply()[0], 226)

    def test_an_upload(self):
        c = self.client()
        data = self.wrap(c, c.pasv())
        self.assertEqual(c.cmd("STOR up")[0], 150)
        data.sendall(BIG[:500000])
        self.prot(c, "C")
        data.sendall(BIG[500000:])
        data.unwrap()
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        with open(os.path.join(self.server.home, "up"), "rb") as f:
            self.assertEqual(f.read(), BIG)

    def test_the_other_way_round(self):
        c = self.client("C")
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        start = data.recv(1000)
        self.prot(c, "P")
        self.assertEqual(start + self.read(data), BIG)
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        self.get(c, True)

    def test_active_mode(self):
        c = self.client()
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            c.send("PORT 127,0,0,1,%d,%d" % (port // 256, port % 256))
            raw, _ = listener.accept()
        self.assertEqual(c.read_reply()[0], 200)
        data = self.wrap(c, raw)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        start = data.recv(1000)
        self.prot(c, "C")
        self.assertEqual(start + self.read(data), BIG)
        data.close()
        self.assertEqual(c.read_reply()[0], 226)

    # ---- before the transfer --------------------------------------------------
    def test_prot_between_pasv_and_the_connection(self):
        """As before: the data connection has the protection of when it is opened."""
        c = self.client("C")
        code, text = c.cmd("EPSV")
        self.assertEqual(code, 229)
        port = int(text.split("|||")[1].split("|")[0])
        self.prot(c, "P")
        raw = socket.create_connection((HOST, port), timeout=20)
        data = self.wrap(c, raw)
        self.assertEqual(c.cmd("RETR small")[0], 150)
        self.assertEqual(self.read(data), b"content")
        data.close()
        self.assertEqual(c.read_reply()[0], 226)

    def test_prot_after_the_connection_is_never_in_clear_text(self):
        c = self.client("C")
        raw = c.pasv()
        self.addCleanup(raw.close)
        time.sleep(0.3)
        self.prot(c, "P")
        for command in ("RETR small", "LIST", "MLSD", "STOR x"):
            self.assertEqual(c.cmd(command)[0], 425, command)
        raw.settimeout(0.3)
        with self.assertRaises(TimeoutError):
            raw.recv(100)
        self.get(c, True)

    def test_prot_back_and_forth(self):
        c = self.client()
        data = self.wrap(c, c.pasv())
        self.prot(c, "C")
        self.assertEqual(c.cmd("RETR small")[0], 425)
        self.prot(c, "P")                                               # as it was: the connection is good again
        self.assertEqual(c.cmd("RETR small")[0], 150)
        self.assertEqual(self.read(data), b"content")
        data.close()
        self.assertEqual(c.read_reply()[0], 226)

    def test_the_command_before_the_connection(self):
        """The 150 says with which protection: a PROT that comes before the connection does not change it."""
        c = self.client()
        code, text = c.cmd("EPSV")
        port = int(text.split("|||")[1].split("|")[0])
        self.assertEqual(c.cmd("RETR small")[0], 150)
        self.prot(c, "C")
        data = self.wrap(c, socket.create_connection((HOST, port), timeout=20))
        self.assertEqual(self.read(data), b"content")
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        self.get(c, False)


if __name__ == "__main__":
    unittest.main()
