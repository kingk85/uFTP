"""Active mode (PORT, EPRT): the server connects when the transfer command arrives, not before (RFC 959 section 3.2).

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_active_mode.py -v
Environment overrides: UFTP_BIN, UFTP_ACTIVE_PORT (default 2520).
"""

import os
import re
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, listening_socket, port_argument  # noqa: E402

PORT = int(os.environ.get("UFTP_ACTIVE_PORT", "2520"))
CONTENT = b"active mode content"
CONNECT_LIMIT = 30                                      # ACTIVE_CONNECT_TIMEOUT_MS


def port_command(port):
    return "PORT " + port_argument(HOST, port)


def eprt_command(port):
    return "EPRT |1|%s|%d|" % (HOST, port)


def free_port():
    """A port where nobody listens."""
    listener, port = listening_socket()
    listener.close()
    return port


def listen_on(port):
    listener = socket.create_server((HOST, port))
    listener.settimeout(5)
    return listener


class ActiveModeCase(unittest.TestCase):
    OFFSET = 0
    CONFIG = {"MAXIMUM_LOG_FILES": 1}

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT + cls.OFFSET, extra_config=cls.CONFIG)
        cls.addClassCleanup(cls.server.stop)
        cls.server.start()

    def setUp(self):
        self.write("file", CONTENT)

    def path(self, name):
        return os.path.join(self.server.home, name)

    def write(self, name, content):
        with open(self.path(name), "wb") as f:
            f.write(content)

    def content(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def client(self, timeout=10):
        c = FtpControl(self.server.port, self.server.user, self.server.password, timeout=timeout)
        self.addCleanup(c.close)
        return c

    def silent_port(self):
        """A port that does not answer to a connection (its queue is full): as behind a firewall that drops."""
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind((HOST, 0))
        listener.listen(0)
        for _ in range(4):
            s = socket.socket()
            self.addCleanup(s.close)
            s.setblocking(False)
            s.connect_ex(listener.getsockname())
        time.sleep(0.1)
        return listener.getsockname()[1]

    def receive(self, listener):
        data, _ = listener.accept()
        data.settimeout(5)
        received = b""
        with data:
            while True:
                part = data.recv(65536)
                if not part:
                    return received
                received += part

    def in_step(self, c):
        """Every command had its reply, and no other one is on the way."""
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertEqual(c.cmd("SYST")[0], 215)


class ActiveModeTests(ActiveModeCase):
    def test_no_connection_before_the_transfer_command(self):
        for command in (port_command, eprt_command):
            with self.subTest(command.__name__):
                c = self.client()
                listener, port = listening_socket()
                self.addCleanup(listener.close)
                self.assertEqual(c.cmd(command(port))[0], 200)
                listener.settimeout(0.5)
                with self.assertRaises(TimeoutError):
                    listener.accept()
                listener.settimeout(5)
                self.assertEqual(c.cmd("RETR file")[0], 150)
                self.assertEqual(self.receive(listener), CONTENT)
                self.assertEqual(c.read_reply()[0], 226)
                self.in_step(c)

    def test_the_client_listens_after_port(self):
        """RFC 959: the user must listen before the transfer command, not before PORT."""
        for command in (port_command, eprt_command):
            for transfer in ("LIST", "NLST", "MLSD", "RETR file"):
                with self.subTest(command=command.__name__, transfer=transfer):
                    c = self.client()
                    port = free_port()
                    self.assertEqual(c.cmd(command(port))[0], 200)
                    with listen_on(port) as listener:
                        self.assertEqual(c.cmd(transfer)[0], 150)
                        received = self.receive(listener)
                    self.assertIn(CONTENT if "RETR" in transfer else b"file", received)
                    self.assertEqual(c.read_reply()[0], 226)
                    self.in_step(c)

    def test_uploads_when_the_client_listens_after_port(self):
        for transfer, expected in (("STOR", CONTENT), ("APPE", CONTENT + CONTENT)):
            c = self.client()
            port = free_port()
            self.assertEqual(c.cmd(port_command(port))[0], 200)
            with listen_on(port) as listener:
                self.assertEqual(c.cmd(transfer + " up")[0], 150)
                data, _ = listener.accept()
                data.sendall(CONTENT)
                data.close()
            self.assertEqual(c.read_reply()[0], 226)
            self.assertEqual(self.content("up"), expected)

    def test_replies_in_order_when_the_commands_come_together(self):
        for i in range(40):
            c = self.client()
            listener, port = listening_socket()
            with listener:
                c.send(port_command(port).encode() + b"\r\nRETR file\r\nNOOP\r\n")
                self.assertEqual([c.read_reply()[0], c.read_reply()[0]], [200, 150])
                self.assertEqual(self.receive(listener), CONTENT)
                self.assertEqual(sorted([c.read_reply()[0], c.read_reply()[0]]), [200, 226])
            c.close()

    def test_nobody_listens(self):
        """The error is the one of the transfer command, and the session goes on."""
        for command in (port_command, eprt_command):
            for transfer in ("LIST", "NLST", "MLSD", "RETR file", "STOR new", "APPE new"):
                with self.subTest(command=command.__name__, transfer=transfer):
                    c = self.client()
                    self.assertEqual(c.cmd(command(free_port()))[0], 200)
                    self.assertEqual(c.cmd(transfer)[0], 150)
                    self.assertEqual(c.read_reply()[0], 425)
                    self.in_step(c)
                    self.assertEqual(c.cmd("LIST")[0], 425)             # one PORT, one transfer
                    listener, port = listening_socket()
                    with listener:
                        self.assertEqual(c.cmd(command(port))[0], 200)
                        self.assertEqual(c.cmd("RETR file")[0], 150)
                        self.assertEqual(self.receive(listener), CONTENT)
                    self.assertEqual(c.read_reply()[0], 226)

    def test_an_upload_that_can_not_connect_does_not_touch_the_file(self):
        for transfer in ("STOR", "APPE"):
            c = self.client()
            self.write("old", b"precious")
            for name in ("old", "never"):
                self.assertEqual(c.cmd(port_command(free_port()))[0], 200)
                self.assertEqual(c.cmd("%s %s" % (transfer, name))[0], 150)
                self.assertEqual(c.read_reply()[0], 425)
            self.assertEqual(self.content("old"), b"precious")
            self.assertFalse(os.path.exists(self.path("never")))

    def test_a_refused_command_does_not_connect_and_port_is_still_good(self):
        c = self.client()
        listener, port = listening_socket()
        with listener:
            self.assertEqual(c.cmd(port_command(port))[0], 200)
            self.assertEqual(c.cmd("RETR missing")[0], 550)
            listener.settimeout(0.3)
            with self.assertRaises(TimeoutError):
                listener.accept()
            listener.settimeout(5)
            self.assertEqual(c.cmd("RETR file")[0], 150)
            self.assertEqual(self.receive(listener), CONTENT)
        self.assertEqual(c.read_reply()[0], 226)

    def test_the_last_port_wins(self):
        c = self.client()
        first, first_port = listening_socket()
        second, second_port = listening_socket()
        with first, second:
            self.assertEqual(c.cmd(port_command(first_port))[0], 200)
            self.assertEqual(c.cmd(port_command(second_port))[0], 200)
            self.assertEqual(c.cmd("RETR file")[0], 150)
            self.assertEqual(self.receive(second), CONTENT)
            self.assertEqual(c.read_reply()[0], 226)
            first.settimeout(0.3)
            with self.assertRaises(TimeoutError):
                first.accept()

    def test_a_port_that_does_not_answer_has_a_limit(self):
        c = self.client(timeout=CONNECT_LIMIT + 15)
        self.assertEqual(c.cmd(port_command(self.silent_port()))[0], 200)
        begin = time.monotonic()
        self.assertEqual(c.cmd("RETR file")[0], 150)
        other = self.client()                                           # the others do not wait
        self.in_step(other)
        self.in_step(c)                                                 # nor the commands of the same client
        self.assertLess(time.monotonic() - begin, 5)
        self.assertEqual(c.read_reply()[0], 425)
        self.assertAlmostEqual(time.monotonic() - begin, CONNECT_LIMIT, delta=5)
        self.in_step(c)

    def test_a_transfer_that_can_not_connect_is_in_the_log(self):
        c = self.client()
        port = free_port()
        c.cmd(port_command(port))
        self.assertEqual(c.cmd("RETR file")[0], 150)
        self.assertEqual(c.read_reply()[0], 425)
        time.sleep(0.2)
        log = self.server.log_folder_text()
        self.assertRegex(log, r"active data connection to 127\.0\.0\.1 port %d failed: Connection refused" % port)
        self.assertRegex(log, r"RETR \S*file failed: can not open the data connection")


class StoppedWhileConnectingTests(ActiveModeCase):
    """The worker is waiting for a port that does not answer: it is stopped at once, and no descriptor stays open."""
    OFFSET = 1

    def descriptors(self):
        return len(os.listdir("/proc/%d/fd" % self.server.process.pid))

    def descriptors_at_rest(self):
        """With a client that has been served: the server listens before it has opened everything it needs."""
        c = self.client()
        count = self.descriptors() - 1
        c.close()
        return count

    def connecting(self, port):
        c = self.client()
        self.assertEqual(c.cmd(port_command(port))[0], 200)
        self.assertEqual(c.cmd("RETR file")[0], 150)
        time.sleep(0.05)
        return c

    def no_descriptor_is_lost(self, before):
        deadline = time.monotonic() + 5
        while self.descriptors() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertLessEqual(self.descriptors(), before)

    def check(self, line, replies):
        port = self.silent_port()
        before = self.descriptors_at_rest()
        for _ in range(10):
            c = self.connecting(port)
            begin = time.monotonic()
            c.send(line)
            self.assertEqual([c.read_reply()[0] for _ in replies], replies)
            self.assertLess(time.monotonic() - begin, 2)
            if replies[-1] != 221 and "USER" not in line:
                self.in_step(c)
            c.close()
        self.no_descriptor_is_lost(before)

    def test_abor(self):
        self.check("ABOR", [426, 226])

    def test_user(self):
        self.check("USER " + self.server.user, [426, 331])

    def test_another_port(self):
        self.check(port_command(free_port()), [200])

    def test_pasv(self):
        self.check("PASV", [227])

    def test_the_client_goes_away(self):
        port = self.silent_port()
        before = self.descriptors_at_rest()
        for _ in range(20):
            self.connecting(port).close()
        self.no_descriptor_is_lost(before)
        self.in_step(self.client())


class ActiveTlsTests(ActiveModeCase):
    OFFSET = 2
    CONFIG = {"TLS_REQUIRE_SESSION_REUSE": "true"}

    def tls_client(self):
        c = FtpControl(self.server.port, self.server.user, self.server.password, login=False, timeout=10)
        self.addCleanup(c.close)
        if c.cmd("AUTH TLS")[0] != 234:
            self.skipTest("no TLS in this build")
        c.close()
        c = FtpControl(self.server.port, self.server.user, self.server.password, login=False, timeout=10)
        self.addCleanup(c.close)
        c.start_tls()
        c.login()
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        return c

    def test_download_and_upload(self):
        c = self.tls_client()
        self.assertEqual(c.cmd("PROT P")[0], 200)
        for transfer in ("RETR file", "STOR up"):
            port = free_port()
            self.assertEqual(c.cmd(port_command(port))[0], 200)
            with listen_on(port) as listener:
                self.assertEqual(c.cmd(transfer)[0], 150)
                raw, _ = listener.accept()
                raw.settimeout(5)
                data = c.data_tls(raw=raw)
                if transfer.startswith("RETR"):
                    self.assertEqual(data.recv(1000), CONTENT)
                    self.assertEqual(data.recv(1000), b"")
                else:
                    data.sendall(CONTENT)
                    data.unwrap()
                data.close()
            self.assertEqual(c.read_reply()[0], 226)
        self.assertEqual(self.content("up"), CONTENT)

    def test_prot_between_port_and_the_command(self):
        """Nothing is open yet: the protection is the one of when the command arrives."""
        c = self.tls_client()
        self.assertEqual(c.cmd("PROT C")[0], 200)
        listener, port = listening_socket()
        with listener:
            self.assertEqual(c.cmd(port_command(port))[0], 200)
            self.assertEqual(c.cmd("PROT P")[0], 200)
            self.assertEqual(c.cmd("RETR file")[0], 150)
            raw, _ = listener.accept()
            raw.settimeout(5)
            data = c.data_tls(raw=raw)
            self.assertEqual(data.recv(1000), CONTENT)
            data.close()
        self.assertEqual(c.read_reply()[0], 226)

    def test_the_session_must_be_reused(self):
        c = self.tls_client()
        self.assertEqual(c.cmd("PROT P")[0], 200)
        listener, port = listening_socket()
        with listener:
            self.assertEqual(c.cmd(port_command(port))[0], 200)
            self.assertEqual(c.cmd("RETR file")[0], 150)
            raw, _ = listener.accept()
            raw.settimeout(5)
            data = c.tls_context.wrap_socket(raw, server_hostname=HOST)
            self.assertEqual(c.read_reply()[0], 522)
            data.close()
        self.in_step(c)

    def test_nobody_listens(self):
        c = self.tls_client()
        self.assertEqual(c.cmd("PROT P")[0], 200)
        self.assertEqual(c.cmd(port_command(free_port()))[0], 200)
        self.assertEqual(c.cmd("RETR file")[0], 150)
        self.assertEqual(c.read_reply()[0], 425)
        self.in_step(c)


class TransferLogTests(ActiveModeCase):
    OFFSET = 3
    CONFIG = {"XFERLOG_FILE": "{workdir}/xferlog", "MAXIMUM_LOG_FILES": 1}

    def test_the_transfer_log(self):
        """RETR, STOR and APPE that could not connect: one incomplete transfer of no bytes each."""
        c = self.client()
        for transfer in ("RETR file", "STOR up", "APPE up", "LIST"):
            self.assertEqual(c.cmd(port_command(free_port()))[0], 200)
            self.assertEqual(c.cmd(transfer)[0], 150)
            self.assertEqual(c.read_reply()[0], 425)
        with open(os.path.join(self.server.workdir, "xferlog")) as f:
            lines = f.read().splitlines()
        self.assertEqual([re.sub(r"^.* 127\.0\.0\.1 ", "", line) for line in lines],
                         ["0 /file b _ o r %s ftp 0 * i" % self.server.user] +
                         ["0 /up b _ i r %s ftp 0 * i" % self.server.user] * 2)


class Ipv6Tests(ActiveModeCase):
    OFFSET = 4

    def client6(self):
        try:
            c = FtpControl(self.server.port, self.server.user, self.server.password, timeout=10, host="::1")
        except OSError:
            self.skipTest("no IPv6 here")
        self.addCleanup(c.close)
        return c

    def test_eprt(self):
        c = self.client6()
        listener, port = listening_socket("::1")
        with listener:
            self.assertEqual(c.cmd("EPRT |2|::1|%d|" % port)[0], 200)
            listener.settimeout(0.5)
            with self.assertRaises(TimeoutError):
                listener.accept()
            listener.settimeout(5)
            self.assertEqual(c.cmd("RETR file")[0], 150)
            self.assertEqual(self.receive(listener), CONTENT)
        self.assertEqual(c.read_reply()[0], 226)
        self.assertEqual(c.cmd("EPRT |2|::1|%d|" % port)[0], 200)      # nobody listens now
        self.assertEqual(c.cmd("RETR file")[0], 150)
        self.assertEqual(c.read_reply()[0], 425)
        self.in_step(c)


if __name__ == "__main__":
    unittest.main()
