"""USER and PASS on a connection that has a session already.

A transfer in progress is stopped by USER (426, then 331): its worker used to read the name, the
home, the owner and the speed of a login that the control thread was replacing (use-after-free).
A pending RNFR and REST are dropped, and PASS without a new USER is refused with 503.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_user_switch.py -v
Environment overrides: UFTP_BIN, UFTP_USER_SWITCH_PORT (default 2320).
"""

import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_USER_SWITCH_PORT", "2320"))
PASSWORD = "pw"


class UserSwitchTests(unittest.TestCase):
    extra_config = {}
    port = PORT

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=cls.port, users=[("alice", PASSWORD), ("bob", PASSWORD)],
                                    extra_config=dict({"HOME_0": "{home}/alice/", "HOME_1": "{home}/bob/"}, **cls.extra_config))
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        for name in ("alice", "bob"):
            path = self.path(name)
            os.makedirs(path, exist_ok=True)
            empty_directory(path)

    def path(self, *parts):
        return os.path.join(self.server.home, *parts)

    def connect(self, user="alice", **options):
        c = FtpControl(self.port, user, PASSWORD, timeout=10, **options)
        self.addCleanup(c.close)
        return c

    def make(self, name, size):
        with open(self.path(name), "wb") as f:
            f.truncate(size)

    def data(self, c):
        d = c.pasv()
        self.addCleanup(d.close)
        return d

    def assert_in_step(self, c):
        """No reply too many or too few: the next replies are the ones of the next commands."""
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertEqual(c.cmd("SYST")[0], 215)

    def test_user_during_a_download_gets_426_and_331(self):
        self.make("alice/big", 200 << 20)
        c = self.connect()
        self.data(c)                                    # nobody reads it: the transfer stays in progress
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.3)
        self.assertEqual(c.cmd("USER bob")[0], 426)
        self.assertEqual(c.read_reply()[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assert_in_step(c)

    def test_user_during_an_upload_gets_426_and_331(self):
        c = self.connect()
        d = self.data(c)
        self.assertEqual(c.cmd("STOR up")[0], 150)
        d.sendall(b"x" * 1000)
        time.sleep(0.3)
        self.assertEqual(c.cmd("USER bob")[0], 426)
        self.assertEqual(c.read_reply()[0], 331)
        self.assert_in_step(c)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assertFalse(os.path.exists(self.path("bob", "up")))

    def test_user_after_the_command_and_before_the_data_connection(self):
        """The worker has the command but still waits for the client to connect."""
        self.make("alice/f", 10)
        c = self.connect()
        self.assertEqual(c.cmd("PASV")[0], 227)
        self.assertEqual(c.cmd("RETR f")[0], 150)
        self.assertEqual(c.cmd("USER bob")[0], 426)
        self.assertEqual(c.read_reply()[0], 331)
        self.assert_in_step(c)

    def test_a_new_transfer_works_after_the_switch(self):
        self.make("alice/big", 200 << 20)
        self.make("bob/small", 10)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.2)
        c.send("USER bob")
        self.assertEqual([c.read_reply()[0], c.read_reply()[0]], [426, 331])
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assertEqual(c.download("RETR small", c.pasv()), (226, b"\0" * 10))
        self.assert_in_step(c)

    def test_user_after_a_finished_transfer_gets_only_331(self):
        self.make("alice/f", 10)
        c = self.connect()
        for _ in range(40):                             # USER right behind the 226, again and again
            self.assertEqual(c.download("RETR f", c.pasv())[0], 226)
            self.assertEqual(c.cmd("USER alice")[0], 331)
            self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assert_in_step(c)

    def test_one_final_reply_when_user_meets_the_end_of_the_transfer(self):
        """Either 226 or 426, never both and never none."""
        self.make("alice/f", 10)
        for i in range(60):
            c = self.connect()
            d = self.data(c)
            c.send("RETR f")
            time.sleep((i % 12) * 0.0001)
            c.send("USER bob")
            self.assertEqual(c.read_reply()[0], 150)
            self.assertIn(c.read_reply()[0], (226, 426))
            self.assertEqual(c.read_reply()[0], 331)
            self.assert_in_step(c)
            d.close()
            c.close()

    def test_user_after_abor_does_not_repeat_the_426(self):
        self.make("alice/big", 200 << 20)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.2)
        self.assertEqual(c.cmd("ABOR")[0], 426)
        self.assertEqual(c.read_reply()[0], 226)
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assert_in_step(c)

    @unittest.skipIf(os.geteuid() == 0, "root can write everywhere: the file is made")
    def test_user_after_a_refused_file_gets_only_331(self):
        """553 is sent by the worker itself, not as the reply of its cleanup."""
        os.mkdir(self.path("alice", "dir"))
        os.chmod(self.path("alice", "dir"), 0o555)
        self.addCleanup(os.chmod, self.path("alice", "dir"), 0o755)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("STOR dir/f")[0], 150)
        self.assertEqual(c.read_reply()[0], 553)
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assert_in_step(c)

    def test_user_closes_a_waiting_passive_port(self):
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assertEqual(c.cmd("LIST")[0], 425)         # the data connection of alice is not used by bob
        self.assert_in_step(c)

    def test_auth_during_a_transfer_leaves_no_426_for_the_next_user(self):
        self.make("alice/big", 200 << 20)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.2)
        code, text = c.cmd("AUTH TLS")
        if code == 502:
            self.skipTest("no TLS in this build")
        self.assertEqual(code, 234, text)
        c.sock = tls_client_context().wrap_socket(c.sock, server_hostname="127.0.0.1")
        c.file = c.sock.makefile("rb")
        self.assertEqual(c.cmd("USER alice")[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assert_in_step(c)

    def test_user_without_a_name_does_not_touch_the_transfer(self):
        self.make("alice/big", 200 << 20)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.2)
        self.assertEqual(c.cmd("USER")[0], 501)
        self.assertEqual(c.cmd("ABOR")[0], 426)         # it was still running

    def test_user_drops_a_pending_rest(self):
        self.make("alice/f", 10)
        c = self.connect()
        self.assertEqual(c.cmd("REST 5")[0], 350)
        self.assertEqual(c.cmd("USER alice")[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assertEqual(len(c.download("RETR f", c.pasv())[1]), 10)

    def test_user_drops_a_pending_rnfr(self):
        self.make("alice/f", 10)
        c = self.connect()
        self.assertEqual(c.cmd("RNFR /f")[0], 350)
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assertEqual(c.cmd("RNTO /g")[0], 503)
        self.assertTrue(os.path.exists(self.path("alice", "f")))

    def test_pass_when_logged_in_is_503_and_the_session_goes_on(self):
        self.make("alice/big", 200 << 20)
        c = self.connect()
        self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.2)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 503)
        self.assertEqual(c.cmd("PASS wrong")[0], 503)
        self.assertEqual(c.cmd("PWD")[0], 257)
        self.assertEqual(c.cmd("ABOR")[0], 426)

    def test_a_wrong_password_after_user_can_be_tried_again(self):
        c = self.connect()
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assertEqual(c.cmd("PASS wrong")[0], 530)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)

    def test_user_during_a_protected_transfer(self):
        self.make("alice/big", 200 << 20)
        c = FtpControl(self.port, "alice", PASSWORD, login=False, timeout=10)
        self.addCleanup(c.close)
        try:
            c.start_tls()
        except AssertionError as e:
            self.skipTest("no TLS in this build: %s" % e)
        c.login()
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT P")[0], 200)
        d = c.data_tls(raw=self.data(c))
        self.addCleanup(d.close)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        time.sleep(0.3)
        self.assertEqual(c.cmd("USER bob")[0], 426)
        self.assertEqual(c.read_reply()[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        self.assert_in_step(c)


class UserSwitchSpeedLimitTests(UserSwitchTests):
    """The same with the worker that reads the login all the time (speed limit, transfer log)."""

    port = PORT + 1
    extra_config = {"MAX_DOWNLOAD_SPEED": 900000, "XFERLOG_FILE": "{workdir}/xferlog"}

    def test_many_users_during_a_download(self):
        """Use-after-free in throttleWait() and the transfer log: with AddressSanitizer it stops the server."""
        self.make("alice/big", 20 << 30)
        c = self.connect()
        d = self.data(c)
        self.assertEqual(c.cmd("RETR big")[0], 150)

        def drain(sock):
            try:
                while sock.recv(1 << 20):
                    pass
            except OSError:
                pass

        for sock in (d, c.sock):
            threading.Thread(target=drain, args=(sock,), daemon=True).start()
        blob = b"".join(b"USER " + b"u" * (20 + i * 977 % 3500) + b"\r\n" for i in range(50))
        end = time.monotonic() + 4
        while time.monotonic() < end:
            try:
                c.sock.sendall(blob)
            except OSError:
                break
        c.sock.shutdown(socket.SHUT_RDWR)
        self.assertTrue(self.server.is_running(), self.server.read_log()[:2000])
        self.assert_in_step(self.connect())


if __name__ == "__main__":
    unittest.main()
