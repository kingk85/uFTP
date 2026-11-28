"""The TLS options of the server (FTPS), all with a default that keeps what uFTP did before:

  * TLS_MIN_VERSION = 1.2 (or 1.3): the lowest TLS version offered. 1.0 and 1.1 are never offered;
  * TLS_CIPHERS: the ciphers of TLS 1.2 and lower (an OpenSSL cipher list), default HIGH:!aNULL:!MD5;
  * TLS_CIPHERSUITES: the cipher suites of TLS 1.3 (OpenSSL 1.1.1 or later), default: the ones of OpenSSL;
  * TLS_REQUIRE_SESSION_REUSE = true: a data connection must resume the TLS session of the control connection
    (a data connection that does not is refused with 522); default false.
A value that is not valid stops the server at start, with a message that names the option.

Needs a build with OpenSSL (the tests are skipped without it).
Normally run through test/run_tests.sh. Standalone:  python3 test/test_tls_options.py -v
Environment overrides:  UFTP_BIN, UFTP_TLS_PORT (base control port, default 2175; the classes use the next ports)
"""

import os
import socket
import ssl
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_TLS_PORT", "2175"))
TLS12, TLS13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3


def client_context(low=None, high=None, ciphers=None):
    context = tls_client_context()
    if low is not None:
        context.minimum_version = low
    if high is not None:
        context.maximum_version = high
    if ciphers is not None:
        context.set_ciphers(ciphers)
    return context


class TlsCase(unittest.TestCase):
    server_port = PORT

    def make(self, **config):
        server = UFTPTestServer(port=self.server_port, idle_timeout=60, extra_config=config)
        self.addCleanup(server.stop)
        return server

    def started(self, **config):
        server = self.make(**config)
        try:
            server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))
        if not server.tls_available:
            raise unittest.SkipTest("no openssl command to make the test certificate")
        return server

    def control(self, server, context=None, login=True, protect=True):
        """A control connection with TLS (AUTH TLS and the handshake with `context`)."""
        c = FtpControl(self.server_port, server.user, server.password, login=False)
        self.addCleanup(c.close)
        if c.cmd("AUTH TLS")[0] != 234:
            raise unittest.SkipTest("uFTP was built without OpenSSL support")
        c.sock = (context or client_context()).wrap_socket(c.sock, server_hostname=HOST)
        c.file = c.sock.makefile("rb")
        if login:
            c.login()
            if protect:
                self.assertEqual(c.cmd("PBSZ 0")[0], 200)
                self.assertEqual(c.cmd("PROT P")[0], 200)
        return c

    def refused(self, server, context):
        """True if the handshake of the control connection is refused."""
        c = FtpControl(self.server_port, server.user, server.password, login=False)
        self.addCleanup(c.close)
        if c.cmd("AUTH TLS")[0] != 234:
            raise unittest.SkipTest("uFTP was built without OpenSSL support")
        try:
            c.sock = context.wrap_socket(c.sock, server_hostname=HOST)
        except (ssl.SSLError, OSError):
            return True
        return False

    def stops(self, **config):
        """The text the server wrote when it stopped at start because of the configuration. If it does not stop: a failure,
        unless the build has no OpenSSL (it answers 502 to AUTH TLS), where the options mean nothing."""
        server = self.make(**config)
        try:
            status = server.run_until_exit(timeout=4)
        except subprocess.TimeoutExpired:
            probe = FtpControl(self.server_port, login=False)
            try:
                code = probe.cmd("AUTH TLS")[0]
            finally:
                probe.close()
                server.stop()                              # a loop over values needs the port again
            if code == 502:
                raise unittest.SkipTest("uFTP was built without OpenSSL support")
            self.fail(f"the server started with an invalid value: {config}")
        self.assertNotEqual(status, 0)
        text = server.read_log() + server.log_folder_text()
        server.stop()                                     # the next value of a loop needs the port
        return text


# ---------------------------------------------------------------------------------------
class VersionTests(TlsCase):
    server_port = PORT

    def test_by_default_tls_12_and_13_are_accepted(self):
        server = self.started()
        self.assertEqual(self.control(server, client_context(high=TLS12)).sock.version(), "TLSv1.2")
        self.assertEqual(self.control(server, client_context(low=TLS13)).sock.version(), "TLSv1.3")

    def test_the_minimum_can_be_tls_13(self):
        server = self.started(TLS_MIN_VERSION="1.3")
        self.assertTrue(self.refused(server, client_context(high=TLS12)))
        c = self.control(server, client_context(low=TLS13))
        self.assertEqual(c.sock.version(), "TLSv1.3")
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_the_minimum_12_is_the_default_and_can_be_written(self):
        server = self.started(TLS_MIN_VERSION="1.2")
        self.assertEqual(self.control(server, client_context(high=TLS12)).sock.version(), "TLSv1.2")

    def test_old_versions_can_not_be_chosen(self):
        for value in ("1.1", "1.0", "tls1.2", "3"):
            with self.subTest(value=value):
                self.assertIn("TLS_MIN_VERSION", self.stops(TLS_MIN_VERSION=value, MAXIMUM_LOG_FILES=1))


# ---------------------------------------------------------------------------------------
class CipherTests(TlsCase):
    server_port = PORT + 1

    def test_tls_12_ciphers_can_be_restricted(self):
        server = self.started(TLS_CIPHERS="ECDHE-RSA-AES256-GCM-SHA384")
        self.assertTrue(self.refused(server, client_context(high=TLS12, ciphers="ECDHE-RSA-AES128-GCM-SHA256")))
        c = self.control(server, client_context(high=TLS12, ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"))
        self.assertEqual(c.sock.cipher()[0], "ECDHE-RSA-AES256-GCM-SHA384")

    def test_a_cipher_list_that_matches_nothing_stops_the_server(self):
        self.assertIn("TLS_CIPHERS", self.stops(TLS_CIPHERS="NO-SUCH-CIPHER", MAXIMUM_LOG_FILES=1))

    def test_tls_13_suites_can_be_restricted(self):
        server = self.started(TLS_CIPHERSUITES="TLS_AES_128_GCM_SHA256")
        c = self.control(server, client_context(low=TLS13))
        self.assertEqual(c.sock.cipher()[0], "TLS_AES_128_GCM_SHA256")

    def test_a_suite_list_that_matches_nothing_stops_the_server(self):
        self.assertIn("TLS_CIPHERSUITES", self.stops(TLS_CIPHERSUITES="NO_SUCH_SUITE", MAXIMUM_LOG_FILES=1))

    def test_without_the_options_the_default_ciphers_are_used(self):
        server = self.started()
        self.assertEqual(self.control(server, client_context(high=TLS12)).sock.version(), "TLSv1.2")
        self.assertEqual(self.control(server, client_context(low=TLS13)).sock.cipher()[0], "TLS_AES_256_GCM_SHA384")


# ---------------------------------------------------------------------------------------
class SessionReuseTests(TlsCase):
    server_port = PORT + 2

    def upload(self, c, name, context, session=None):
        """STOR over a TLS data connection that resumes `session` (or does not). Returns (reply code, session_reused)."""
        raw = c.pasv()
        self.assertEqual(c.cmd(f"STOR {name}")[0], 150)
        kwargs = {"session": session} if session is not None else {}
        reused = None
        try:
            data = context.wrap_socket(raw, server_hostname=HOST, **kwargs)
            reused = data.session_reused
            data.sendall(b"payload")
            data.unwrap().close()
        except (ssl.SSLError, OSError):
            raw.close()
        c.sock.settimeout(8)
        return c.read_reply()[0], reused

    def tls12_control(self, server):
        context = client_context(high=TLS12)               # a TLS 1.2 session is available as soon as the handshake ends
        return self.control(server, context), context

    def test_a_data_connection_that_resumes_the_session_is_accepted(self):
        server = self.started(TLS_REQUIRE_SESSION_REUSE="true")
        c, context = self.tls12_control(server)
        code, reused = self.upload(c, "resumed.txt", context, c.sock.session)
        if reused is not True:
            self.skipTest("this client did not resume the session (the server could not be asked to refuse it)")
        self.assertEqual(code, 226)
        self.assertEqual(open(os.path.join(server.home, "resumed.txt"), "rb").read(), b"payload")

    def test_a_data_connection_that_does_not_resume_is_refused_with_522(self):
        server = self.started(TLS_REQUIRE_SESSION_REUSE="true", MAXIMUM_LOG_FILES=1)
        c, context = self.tls12_control(server)
        code, reused = self.upload(c, "fresh.txt", context)               # a new handshake: no session offered
        self.assertFalse(reused)
        self.assertEqual(code, 522)
        self.assertFalse(os.path.exists(os.path.join(server.home, "fresh.txt")))
        deadline = time.monotonic() + 5
        while "reuse" not in server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertIn("TLS_REQUIRE_SESSION_REUSE", server.log_folder_text())
        self.assertEqual(c.cmd("NOOP")[0], 200)                           # the control connection goes on

    def test_by_default_a_new_handshake_on_the_data_connection_is_refused(self):
        server = self.started()
        c, context = self.tls12_control(server)
        code, reused = self.upload(c, "fresh.txt", context)
        self.assertFalse(reused)
        self.assertEqual(code, 522)
        self.assertFalse(os.path.exists(os.path.join(server.home, "fresh.txt")))

    def test_the_reuse_is_not_asked_of_a_connection_without_tls_on_the_data_channel(self):
        """PROT C (clear data): nothing to resume, nothing refused."""
        server = self.started(TLS_REQUIRE_SESSION_REUSE="true")
        c = self.control(server, protect=False)
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT C")[0], 200)
        self.assertEqual(c.upload("STOR clear.txt", c.pasv(), b"clear"), 226)


if __name__ == "__main__":
    unittest.main()
