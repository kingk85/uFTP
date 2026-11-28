"""The TLS session of the data connection and the uploads that end with a TLS error.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_tls_data_channel.py -v
Environment overrides: UFTP_BIN, UFTP_TLS_DATA_PORT (default 2350).
"""

import os
import shutil
import socket
import ssl
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_TLS_DATA_PORT", "2350"))
VERSIONS = (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)


class TlsCase(unittest.TestCase):
    port = PORT
    extra_config = {}

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=cls.port, extra_config=cls.extra_config)
        cls.server.start()
        try:
            probe = FtpControl(cls.port, login=False)
            code = probe.cmd("AUTH TLS")[0]
            probe.close()
        except OSError:
            code = 0
        if code != 234:
            cls.server.stop()
            raise unittest.SkipTest("no TLS in this build")

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        with open(os.path.join(self.server.home, "secret"), "w") as f:
            f.write("S3CRET")

    def context(self, version):
        context = tls_client_context()
        context.minimum_version = context.maximum_version = version
        return context

    def control(self, context, login=True, user=None, session=None):
        c = FtpControl(self.port, self.server.user, self.server.password, login=False, timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("AUTH TLS")[0], 234)
        c.sock = context.wrap_socket(c.sock, server_hostname=HOST, session=session)
        c.file = c.sock.makefile("rb")
        if login:
            c.login(user, dict(self.server.users)[user] if user else None)
            self.protect(c)
        else:
            c.cmd("NOOP")                                   # reads the ticket of TLS 1.3
        return c

    def protect(self, c):
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT P")[0], 200)

    def data(self, c, context, session):
        data = context.wrap_socket(c.pasv(), server_hostname=HOST, session=session)
        self.addCleanup(data.close)
        return data

    def final_code(self, c, command):
        code, _ = c.cmd(command)
        return c.read_reply()[0] if code == 150 else code

    def fetch(self, c, context, session):
        """(final code, data) of RETR secret on a data connection that offers the session."""
        data = self.data(c, context, session)
        c.send("RETR secret")
        code, _ = c.read_reply()
        content = b""
        if code == 150:
            try:
                while True:
                    part = data.recv(100)
                    if not part:
                        break
                    content += part
            except OSError:
                pass
            code, _ = c.read_reply()
        return code, content


class SessionReuseTests(TlsCase):
    extra_config = {"TLS_REQUIRE_SESSION_REUSE": "true"}

    def each_version(self):
        for version in VERSIONS:
            with self.subTest(version=version.name):
                yield self.context(version)

    def test_the_session_of_the_control_connection(self):
        for context in self.each_version():
            c = self.control(context)
            for _ in range(3):
                self.assertEqual(self.fetch(c, context, c.sock.session), (226, b"S3CRET"))

    def test_the_session_of_a_connection_that_did_not_log_in(self):
        for context in self.each_version():
            stranger = self.control(context, login=False)
            victim = self.control(context)
            code, content = self.fetch(victim, context, stranger.sock.session)
            self.assertNotEqual(code, 226)
            self.assertEqual(content, b"")

    def test_the_session_of_another_user_or_connection(self):
        for user in (None, "tester2"):
            for context in self.each_version():
                other = self.control(context, user=user)
                c = self.control(context)
                code, content = self.fetch(c, context, other.sock.session)
                self.assertNotEqual(code, 226)
                self.assertEqual(content, b"")
                self.assertEqual(self.fetch(c, context, c.sock.session), (226, b"S3CRET"))      # the right one, after

    def test_no_session(self):
        for context in self.each_version():
            c = self.control(context)
            self.assertNotEqual(self.fetch(c, context, None)[0], 226)

    def test_a_control_connection_that_offers_the_session_of_another(self):
        """It is not resumed, the connection works all the same."""
        for context in self.each_version():
            first = self.control(context)
            second = self.control(context, session=first.sock.session)
            self.assertFalse(second.sock.session_reused)
            self.assertEqual(self.fetch(second, context, second.sock.session), (226, b"S3CRET"))

    def test_the_session_of_before_a_new_auth(self):
        for context in self.each_version():
            c = self.control(context)
            old = c.sock.session
            raw_code, _ = c.cmd("CCC")
            self.assertEqual(raw_code, 200)
            c.sock = c.sock.unwrap()
            c.file = c.sock.makefile("rb")
            self.assertEqual(c.cmd("AUTH TLS")[0], 234)
            c.sock = context.wrap_socket(c.sock, server_hostname=HOST)
            c.file = c.sock.makefile("rb")
            c.login()
            self.protect(c)
            self.assertNotEqual(self.fetch(c, context, old)[0], 226)
            self.assertEqual(self.fetch(c, context, c.sock.session), (226, b"S3CRET"))

    @unittest.skipIf(shutil.which("lftp") is None, "no lftp")
    def test_lftp_with_parallel_transfers(self):
        out = os.path.join(self.server.workdir, "lftp")
        shutil.rmtree(out, ignore_errors=True)
        src = os.path.join(self.server.home, "many")
        os.makedirs(src, exist_ok=True)
        for i in range(20):
            with open(os.path.join(src, "f%d" % i), "wb") as f:
                f.write(os.urandom(50000))
        script = ("set ssl:verify-certificate no; set ftp:ssl-force yes; set ftp:ssl-protect-data yes; set net:max-retries 2; set net:timeout 10;"
                  "open -u %s,%s -p %d %s; mirror --parallel=4 many %s; mirror -R --parallel=4 %s back; bye"
                  % (self.server.user, self.server.password, self.port, HOST, out, out))
        result = subprocess.run(["lftp", "-c", script], capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(os.listdir(os.path.join(self.server.home, "back"))), 20)


class NoSessionReuseTests(TlsCase):
    """The option off: nothing is required of the data connection."""
    extra_config = {"TLS_REQUIRE_SESSION_REUSE": "false"}

    port = PORT + 1

    def test_any_session_or_none(self):
        for version in VERSIONS:
            context = self.context(version)
            other = self.control(context)
            c = self.control(context)
            for session in (None, other.sock.session, c.sock.session):
                self.assertEqual(self.fetch(c, context, session), (226, b"S3CRET"))
            self.assertTrue(self.control(context, session=c.sock.session).sock.session_reused)


class UploadTests(TlsCase):
    port = PORT + 2

    def upload(self, context, payload, end):
        c = self.control(context)
        data = self.data(c, context, c.sock.session)
        code, text = c.cmd("STOR up.bin")
        self.assertEqual(code, 150, text)
        if payload:
            data.sendall(payload)
        fd = os.dup(data.fileno())
        raw = socket.socket(fileno=fd)
        self.addCleanup(raw.close)
        end(data, raw)
        code, text = c.read_reply()
        self.assertEqual(c.cmd("NOOP")[0], 200)
        return code, os.path.getsize(os.path.join(self.server.home, "up.bin"))

    @staticmethod
    def broken_record(data, raw):
        raw.sendall(b"\x17\x03\x03\x00\x40" + b"A" * 64)

    @staticmethod
    def not_tls(data, raw):
        raw.sendall(b"this is not a TLS record at all")

    @staticmethod
    def cut_record(data, raw):
        raw.sendall(b"\x17\x03\x03\x40\x00" + b"A" * 100)          # announces 16384 bytes
        raw.shutdown(socket.SHUT_WR)

    @staticmethod
    def closed(data, raw):
        try:
            data.unwrap()
        except (OSError, ssl.SSLError):
            pass
        raw.shutdown(socket.SHUT_WR)

    @staticmethod
    def closed_without_alert(data, raw):
        raw.shutdown(socket.SHUT_WR)

    def test_a_broken_record_is_a_failure(self):
        for version in VERSIONS:
            for payload in (b"", b"x" * 100000):
                for end in (self.broken_record, self.not_tls):
                    with self.subTest(version=version.name, size=len(payload), end=end.__name__):
                        self.assertEqual(self.upload(self.context(version), payload, end)[0], 426)

    def test_a_regular_end_is_complete(self):
        for version in VERSIONS:
            for size in (0, 1, 100000):
                for end in (self.closed, self.closed_without_alert):
                    with self.subTest(version=version.name, size=size, end=end.__name__):
                        self.assertEqual(self.upload(self.context(version), b"x" * size, end), (226, size))

    def test_the_server_goes_on_after_a_record_that_is_cut(self):
        for version in VERSIONS:
            self.assertIn(self.upload(self.context(version), b"x" * 1000, self.cut_record)[0], (226, 426))


if __name__ == "__main__":
    unittest.main()
