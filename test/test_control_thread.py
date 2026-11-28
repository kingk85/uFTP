"""The control thread serves every client: it must not wait for one that is busy with a slow command.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_control_thread.py -v
Environment overrides: UFTP_BIN, UFTP_CONTROL_THREAD_PORT (default 2330).
"""

import os
import socket
import sys
import tempfile
import shutil
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_CONTROL_THREAD_PORT", "2330"))
LIMIT = 0.8                             # seconds: the waits that are tested for are of 2 seconds and more


class ControlThreadCase(unittest.TestCase):
    def start(self, port, **options):
        server = UFTPTestServer(port=port, **options)
        self.addCleanup(server.stop)
        server.start()
        return server

    def connect(self, server, tls=False, login=True):
        c = FtpControl(server.port, server.user, server.password, login=False, timeout=15)
        self.addCleanup(c.close)
        if tls:
            try:
                c.start_tls()
            except AssertionError as e:
                self.skipTest("no TLS in this build: %s" % e)
        if login:
            c.login()
        return c

    def worst_wait(self, c, seconds):
        worst, end = 0, time.monotonic() + seconds
        while time.monotonic() < end:
            start = time.monotonic()
            self.assertEqual(c.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - start)
            time.sleep(0.02)
        return worst


class StatTests(ControlThreadCase):
    def big_directory(self, server, files=30000):
        os.mkdir(os.path.join(server.home, "d"))
        for i in range(files):
            os.close(os.open(os.path.join(server.home, "d", "%06d" % i + "x" * 150), os.O_CREAT | os.O_WRONLY, 0o644))

    def check(self, tls):
        server = self.start(PORT)
        self.big_directory(server)
        other = self.connect(server)
        other_tls = self.connect(server, tls=tls)
        slow = self.connect(server, tls=tls)
        slow.send("STAT /d")                                    # and never reads the answer
        self.assertLess(self.worst_wait(other, 4), LIMIT)
        self.assertLess(self.worst_wait(other_tls, 0.5), LIMIT)

    def test_stat_of_a_tls_client_that_does_not_read(self):
        self.check(True)

    def test_stat_of_a_client_that_does_not_read(self):
        self.check(False)

    def test_stat_of_a_tls_client_gone_half_way(self):
        server = self.start(PORT)
        self.big_directory(server)
        other = self.connect(server)
        for _ in range(6):
            slow = self.connect(server, tls=True)
            slow.send("STAT /d")
            time.sleep(0.1)
            slow.close()
        self.assertLess(self.worst_wait(other, 4), LIMIT)
        self.assertTrue(server.is_running())

    def test_the_answer_of_stat_and_the_commands_behind_it_are_whole(self):
        server = self.start(PORT)
        self.big_directory(server, 3000)
        c = self.connect(server, tls=True)
        c.send("STAT /d\r\nNOOP\r\nPWD")
        code, text = c.read_reply()
        self.assertEqual(code, 213)
        self.assertEqual(text.count("xxxxx\r\n"), 3000)
        self.assertEqual(c.read_reply()[0], 200)
        self.assertEqual(c.read_reply()[0], 257)

    def test_stat_during_a_transfer_that_fails(self):
        """The data worker asks to close the client (markClientForClosing) while STAT is writing on the same TLS object."""
        server = self.start(PORT)
        self.big_directory(server, 8000)
        other = self.connect(server)
        for _ in range(10):
            c = self.connect(server, tls=True)
            self.assertEqual(c.cmd("PBSZ 0")[0], 200)
            self.assertEqual(c.cmd("PROT P")[0], 200)
            data = c.pasv()
            c.send("STAT /d")
            data.sendall(b"this is not TLS" * 10)               # the handshake of the data connection fails
            time.sleep(0.05)
            data.close()
            c.close()
        self.assertLess(self.worst_wait(other, 2), LIMIT)
        self.assertTrue(server.is_running(), server.read_log()[:2000])


class HookTests(ControlThreadCase):
    """A login that waits for a slow authentication hook."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-control-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.hook = os.path.join(self.work, "hook.sh")
        with open(self.hook, "w") as f:
            f.write("#!/bin/sh\ncat >/dev/null\nsleep 4\nexit 1\n")
        os.chmod(self.hook, 0o755)

    def waiting_login(self, server):
        c = self.connect(server, login=False)
        self.assertEqual(c.cmd("USER unknown")[0], 331)
        c.send("PASS x")
        time.sleep(0.3)
        return c

    def test_login_timeout_during_the_hook(self):
        server = self.start(PORT + 1, extra_config={"AUTH_HOOK": self.hook, "AUTH_HOOK_TIMEOUT_SECONDS": 10, "LOGIN_TIMEOUT": 1})
        other = self.connect(server)
        c = self.waiting_login(server)
        self.assertLess(self.worst_wait(other, 6), LIMIT)
        self.assertEqual(c.read_reply()[0], 530)                # the answer of the hook comes first
        self.assertEqual(c.read_reply()[0], 421)                # then the timeout
        self.assertEqual(c.sock.recv(10), b"")

    def test_idle_timeout_during_the_hook(self):
        server = self.start(PORT + 1, idle_timeout=1, extra_config={"AUTH_HOOK": self.hook, "AUTH_HOOK_TIMEOUT_SECONDS": 10, "LOGIN_TIMEOUT": 0})
        c = self.waiting_login(server)
        self.assertEqual(c.read_reply()[0], 530)

    def test_a_full_server_during_the_hook(self):
        server = self.start(PORT + 1, max_connections=2, extra_config={"AUTH_HOOK": self.hook, "AUTH_HOOK_TIMEOUT_SECONDS": 10})
        other = self.connect(server)
        c = self.waiting_login(server)
        with socket.create_connection((HOST, server.port), timeout=5) as third:
            self.assertLess(self.worst_wait(other, 2), LIMIT)
            self.assertTrue(third.recv(100).startswith(b"421"))
        self.assertEqual(c.read_reply()[0], 530)
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_the_client_goes_away_during_the_hook(self):
        server = self.start(PORT + 1, max_connections=2, extra_config={"AUTH_HOOK": self.hook, "AUTH_HOOK_TIMEOUT_SECONDS": 10})
        other = self.connect(server)
        self.waiting_login(server).close()
        self.assertLess(self.worst_wait(other, 5), LIMIT)
        self.connect(server)                                    # the slot is free again


if __name__ == "__main__":
    unittest.main()
