"""CONTROL_SOCKET and uftpctl.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_control_socket.py -v
Environment overrides: UFTP_BIN, UFTP_CONTROL_TEST_PORT (default 2467), UFTPCTL (default: compiled here).
"""

import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_CONTROL_TEST_PORT", "2467"))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class ControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-control-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        cls.program = os.environ.get("UFTPCTL") or os.path.join(cls.work, "uftpctl")
        if not os.environ.get("UFTPCTL"):
            try:
                subprocess.run(["cc", "-Wall", "-Wextra", "-g", "-fsanitize=address,undefined", os.path.join(ROOT, "tools", "uftpctl.c"), "-o", cls.program],
                               check=True, capture_output=True)
            except (OSError, subprocess.CalledProcessError) as e:
                raise unittest.SkipTest("no compiler: %s" % e)
        cls.socket = os.path.join(cls.work, "control.sock")

    def start(self, **config):
        server = UFTPTestServer(port=PORT, users=[("one", "pw"), ("two", "pw")], max_connections=30, max_per_ip=30,
                                extra_config=dict({"CONTROL_SOCKET": self.socket, "MAXIMUM_LOG_FILES": 2}, **config))
        self.addCleanup(server.stop)
        server.start()
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(200 << 20)
        deadline = time.monotonic() + 5                                 # the connection that start() made to see that it is up
        while "CONTROL_SOCKET" not in config and self.who() != [] and time.monotonic() < deadline:
            time.sleep(0.05)
        return server

    def client(self, user="one"):
        c = FtpControl(PORT, user, "pw", timeout=20)
        self.addCleanup(c.close)
        return c

    def ctl(self, *arguments, where=None):
        r = subprocess.run([self.program] + (["--socket", self.socket] if where is None else where) + list(arguments), cwd=self.work,
                           capture_output=True, text=True, timeout=30)
        return r.returncode, r.stdout + r.stderr

    def who(self):
        code, out = self.ctl("who")
        self.assertEqual(code, 0, out)
        return sorted((line.split(None, 6) for line in out.splitlines()[1:]), key=lambda row: int(row[0]))      # as they came

    def raw(self, data, wait=5):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(wait)
            s.connect(self.socket)
            s.sendall(data)
            answer = b""
            while True:
                part = s.recv(65536)
                if not part:
                    return answer
                answer += part

    def closed(self, c):
        code, _ = c.read_reply()
        self.assertEqual(code, 421)
        with self.assertRaises((EOFError, OSError)):
            c.cmd("NOOP")

    def test_status(self):
        self.start()
        a, _ = self.client(), self.client("two")
        code, out = self.ctl("status")
        self.assertEqual(code, 0)
        self.assertIn("connections 2 of 30, logged in 2", out)
        self.assertIn("transfers 0", out)
        data = a.pasv()
        self.assertEqual(a.cmd("RETR big")[0], 150)
        self.assertIn("transfers 1", self.ctl("status")[1])
        data.close()

    def test_who(self):
        self.start()
        self.assertEqual(self.who(), [])
        a = self.client()
        waiting = FtpControl(PORT, login=False)
        self.addCleanup(waiting.close)
        data = a.pasv()
        self.assertEqual(a.cmd("RETR big")[0], 150)
        rows = self.who()
        self.assertEqual([r[1] for r in rows], ["one", "-"])
        self.assertIn("127.0.0.1", rows[0][2])
        self.assertTrue(rows[0][6].startswith("RETR ") and rows[0][6].endswith("/big"), rows)
        self.assertEqual(rows[1][6], "-")
        data.close()
        self.assertEqual(a.read_reply()[0], 426)
        time.sleep(0.2)
        self.assertEqual(self.who()[0][6], "-")

    def test_kick(self):
        server = self.start()
        a, b = self.client(), self.client()
        first, second = [r[0] for r in self.who()]
        self.assertEqual(self.ctl("kick", first)[0], 0)
        self.closed(a)
        self.assertEqual(b.cmd("NOOP")[0], 200)
        self.assertEqual([r[0] for r in self.who()], [second])
        code, out = self.ctl("kick", first)                             # not the one that took its place
        self.assertEqual(code, 1)
        c = self.client()
        self.assertEqual(self.ctl("kick", first)[0], 1)
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertIn("closed with uftpctl", server.log_folder_text())

    def test_kick_user(self):
        self.start()
        a, b, other = self.client(), self.client(), self.client("two")
        pending = FtpControl(PORT, login=False)                         # USER is not a login
        self.addCleanup(pending.close)
        self.assertEqual(pending.cmd("USER one")[0], 331)
        self.assertEqual(self.ctl("kick-user", "one"), (0, "closed 2\n"))
        self.closed(a)
        self.closed(b)
        self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertEqual(pending.cmd("NOOP")[0], 200)
        self.assertEqual(self.ctl("kick-user", "one")[0], 1)

    def test_kick_during_a_transfer(self):
        server = self.start()
        for command in ("RETR big", "STOR up"):
            c = self.client()
            data = c.pasv()
            self.assertEqual(c.cmd(command)[0], 150)
            time.sleep(0.2)
            self.assertEqual(self.ctl("kick", self.who()[-1][0])[0], 0)
            time.sleep(0.5)
            self.assertEqual(self.who(), [])
            data.close()
            c.close()
        self.assertEqual(self.client().cmd("NOOP")[0], 200)
        self.assertLess(len(os.listdir("/proc/%d/fd" % server.process.pid)), 20)

    def test_kick_a_tls_client_and_one_that_is_negotiating(self):
        self.start()
        c = FtpControl(PORT, login=False)
        self.addCleanup(c.close)
        if c.cmd("AUTH TLS")[0] != 234:
            self.skipTest("no TLS in this build")
        self.assertEqual(self.ctl("kick", self.who()[0][0])[0], 0)
        self.assertEqual(c.file.read(10), b"")                          # nothing in clear text in the handshake
        c = FtpControl(PORT, "one", "pw", login=False)
        self.addCleanup(c.close)
        c.start_tls()
        c.login()
        self.assertEqual(self.who()[0][3], "yes")
        self.assertEqual(self.ctl("kick", self.who()[0][0])[0], 0)
        self.assertEqual(c.read_reply()[0], 421)

    def test_kick_a_client_that_does_not_read(self):
        self.start()
        stuck, other = self.client(), self.client("two")
        identifier = self.who()[0][0]
        stuck.sock.settimeout(1)
        try:
            for _ in range(2000):
                stuck.sock.sendall(b"STAT big\r\n" * 100)
        except OSError:
            pass
        start = time.monotonic()
        self.ctl("kick", identifier)
        self.assertLess(time.monotonic() - start, 12)
        self.assertEqual(other.cmd("NOOP")[0], 200)

    def test_reload(self):
        server = self.start()
        code, out = self.ctl("reload")
        if "no TLS" in out:
            self.assertEqual(code, 1)
            return
        if "valid until" not in out:
            self.assertEqual(code, 0)
            self.skipTest("no TLS in this build")
        self.assertEqual(code, 0)
        self.assertIn("valid until", out)
        os.unlink(os.path.join(server.workdir, "cert.pem"))
        code, out = self.ctl("reload")
        self.assertEqual(code, 1)
        self.assertIn("not found", out)

    def test_requests_that_are_not_valid(self):
        server = self.start()
        for request in (b"\n", b"nothing\n", b"kick\n", b"kick x\n", b"kick 1x\n", b"kick -1\n", b"kick 0\n", b"kick 99999999999999999999999\n", b"kick  1\n",
                        b"kick-user \n", b"who \n", b"status\nwho\n", b"who\0\n", b"x" * 255, b"\xff" * 100 + b"\n", b"%s%n%s\n"):
            answer = self.raw(request)
            self.assertTrue(answer.startswith(b"ERROR "), (request[:20], answer))
        self.assertTrue(server.is_running())
        self.assertEqual(self.ctl("status")[0], 0)

    def test_one_that_says_nothing(self):
        self.start()
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(self.socket)
            start = time.monotonic()
            self.assertEqual(self.ctl("status")[0], 0)                  # after its 2 seconds
            self.assertLess(time.monotonic() - start, 6)
        c = self.client()
        with socket.socket(socket.AF_UNIX) as s:                        # nor does it stop the clients
            s.connect(self.socket)
            start = time.monotonic()
            self.assertEqual(c.cmd("NOOP")[0], 200)
            self.assertLess(time.monotonic() - start, 1)

    def test_names_do_not_reach_the_terminal_as_they_are(self):
        server = self.start()
        with open(os.path.join(server.home, "evil\x1b[31m\x07"), "wb") as f:
            f.truncate(200 << 20)
        c = self.client()
        data = c.pasv()
        self.assertEqual(c.cmd("RETR evil\x1b[31m\x07")[0], 150)
        answer = self.raw(b"who\n")
        self.assertNotIn(b"\x1b", answer)
        self.assertNotIn(b"\x07", answer)
        self.assertIn(b"evil?[31m?", answer)
        data.close()

    def test_many_connections(self):
        server = self.start()
        clients = [self.client() for _ in range(25)]
        self.assertEqual(len(self.who()), 25)
        self.assertEqual(self.ctl("kick-user", "one"), (0, "closed 25\n"))
        for c in clients:
            self.closed(c)
        self.assertTrue(server.is_running())

    def test_under_load(self):
        server = self.start()
        stop, errors = threading.Event(), []

        def work(user):
            while not stop.is_set():
                try:
                    c = FtpControl(PORT, user, "pw", timeout=20)
                    for _ in range(5):
                        c.upload("STOR f-" + user, c.pasv(), b"x" * 5000)
                    c.close()
                except (OSError, EOFError, AssertionError, AttributeError):
                    pass                                                # kicked
                except Exception as e:                                  # noqa: BLE001
                    errors.append(repr(e))

        threads = [threading.Thread(target=work, args=(u,)) for u in ("one", "two") * 4]
        for t in threads:
            t.start()
        end = time.monotonic() + 8
        while time.monotonic() < end:
            self.assertEqual(self.ctl("who")[0], 0)
            self.ctl("kick-user", "one")
            self.assertEqual(self.ctl("status")[0], 0)
        stop.set()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(server.is_running())
        time.sleep(1)
        self.assertEqual(self.who(), [])
        self.assertLess(len(os.listdir("/proc/%d/fd" % server.process.pid)), 12)

    # ---- the socket ---------------------------------------------------------
    def test_off_by_default(self):
        server = self.start(CONTROL_SOCKET=None)
        self.assertFalse(os.path.exists(self.socket))
        self.assertEqual(self.ctl("status")[0], 1)
        self.assertTrue(server.is_running())

    def test_the_permissions_and_the_end(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=5)
        info = os.lstat(self.socket)
        self.assertTrue(stat.S_ISSOCK(info.st_mode))
        self.assertEqual(info.st_mode & 0o777, 0o600)
        server.process.send_signal(signal.SIGTERM)
        self.assertEqual(server.process.wait(10), 0)
        self.assertFalse(os.path.exists(self.socket))

    def test_what_is_there_already(self):
        server = self.start()
        os.kill(server.process.pid, signal.SIGKILL)                     # it leaves its socket
        server.process.wait()
        server.stop()
        self.assertTrue(os.path.exists(self.socket))
        server = self.start()
        self.assertEqual(self.ctl("status")[0], 0)

        second = UFTPTestServer(port=PORT + 1, extra_config={"CONTROL_SOCKET": self.socket})
        self.addCleanup(second.stop)
        self.assertNotEqual(second.run_until_exit(), 0)                 # the one of a server that is running
        self.assertEqual(self.ctl("status")[0], 0)
        second.stop()
        server.stop()
        if os.path.lexists(self.socket):
            os.unlink(self.socket)

        with open(self.socket, "w") as f:
            f.write("precious")
        self.addCleanup(lambda: os.path.lexists(self.socket) and os.unlink(self.socket))
        third = UFTPTestServer(port=PORT, extra_config={"CONTROL_SOCKET": self.socket})
        self.addCleanup(third.stop)
        self.assertNotEqual(third.run_until_exit(), 0)
        with open(self.socket) as f:
            self.assertEqual(f.read(), "precious")

    def test_a_path_that_is_not_valid(self):
        for path in ("relative.sock", "/" + "x" * 200, "/nothing/like/this/s.sock"):
            server = UFTPTestServer(port=PORT, extra_config={"CONTROL_SOCKET": path})
            self.addCleanup(server.stop)
            self.assertNotEqual(server.run_until_exit(), 0)
            server.stop()

    def test_after_a_crash(self):
        server = self.start(RESPAWN_PROCESS="true")
        with open("/proc/{0}/task/{0}/children".format(server.process.pid)) as f:
            child = int(f.read().split()[0])
        os.kill(child, signal.SIGKILL)
        time.sleep(0.3)
        deadline = time.monotonic() + 8
        while self.ctl("status")[0] != 0 and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertEqual(self.ctl("status")[0], 0)

    # ---- the program --------------------------------------------------------
    def test_the_program_reads_a_quoted_socket_path_with_spaces(self):
        path = os.path.join(self.work, "control  socket.sock")
        server = self.start(CONTROL_SOCKET=f'"{path}"')
        config = os.path.join(server.workdir, "uftpd.cfg")

        for option, value in (("--socket", path), ("--config", config)):
            with self.subTest(option=option):
                code, output = self.ctl("status", where=[option, value])
                self.assertEqual(code, 0, output)
                self.assertIn(f"pid {server.process.pid}", output)

    def test_the_program(self):
        self.start()
        config = os.path.join(self.work, "a.cfg")
        for line in ("CONTROL_SOCKET = %s\n", "  CONTROL_SOCKET=\"%s\"\n", "#CONTROL_SOCKET = /x\nCONTROL_SOCKET_X = /y\nCONTROL_SOCKET =%s"):
            with open(config, "w") as f:
                f.write("FTP_PORT = 1\n" + line % self.socket)
            self.assertEqual(self.ctl("status", where=["--config", config])[0], 0, line)
        with open(config, "w") as f:
            f.write("#CONTROL_SOCKET = /x\n")
        self.assertEqual(self.ctl("status", where=["--config", config])[0], 2)
        self.assertEqual(self.ctl("status", where=["--socket", "/" + "x" * 300])[0], 2)
        self.assertEqual(self.ctl("status", where=["--socket", "/nothing"])[0], 1)
        for arguments in ((), ("who", "a", "b"), ("who\nstatus",), ("x" * 400,), ("kick", "1\n2")):
            self.assertEqual(self.ctl(*arguments)[0], 2, arguments)
        self.assertEqual(self.ctl("--help")[0], 0)
        self.assertEqual(self.ctl("nothing")[0], 1)


if __name__ == "__main__":
    unittest.main()
