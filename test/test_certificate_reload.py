"""SIGHUP: the certificate is read again, without closing anybody.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_certificate_reload.py -v
Environment overrides: UFTP_BIN, UFTP_RELOAD_PORT (default 2410).
"""

import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_RELOAD_PORT", "2410"))


def openssl(*arguments):
    subprocess.run(["openssl", *arguments], check=True, capture_output=True)


class Client(FtpControl):
    """Over TLS, with the certificate of the server in `certificate`."""

    def __init__(self, server, login=True, context=None):
        super().__init__(PORT, server.user, server.password, login=False, timeout=20)
        code, text = self.cmd("AUTH TLS")
        assert code == 234, text
        self.context = context or tls_client_context()
        self.sock = self.context.wrap_socket(self.sock, server_hostname=HOST)
        self.file = self.sock.makefile("rb")
        self.certificate = self.sock.getpeercert(True)
        if login:
            self.login()
            assert self.cmd("PBSZ 0")[0] == 200 and self.cmd("PROT P")[0] == 200

    def data(self, session=None):
        return self.data_tls(context=self.context, session=session)

    def get(self, name, session=None):
        data = self.data(session)
        code, text = self.cmd("RETR " + name)
        assert code == 150, text
        content = b""
        while True:
            part = data.recv(65536)
            if not part:
                break
            content += part
        certificate = data.getpeercert(True)
        data.close()
        return self.read_reply()[0], content, certificate


class ReloadCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-reload-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("no openssl")
        for name in "abc":
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.path(name + ".key"), "-out", cls.path(name + ".crt"),
                    "-days", "1", "-subj", "/CN=" + name)
        with open(cls.path("secret"), "w") as f:
            f.write("pass word\n")
        openssl("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", cls.path("b.key"), "-out", cls.path("b-protected.key"), "-passout", "file:" + cls.path("secret"))
        os.chmod(cls.path("secret"), 0o600)

    @classmethod
    def path(cls, name):
        return os.path.join(cls.work, name)

    def der(self, name):
        with open(self.path(name + ".crt")) as f:
            return ssl.PEM_cert_to_DER_cert(f.read())

    def put(self, certificate, key):
        for source, name in ((certificate, "cert.pem"), (key, "key.pem")):
            shutil.copy(self.path(source), self.path(name + ".new"))
            os.replace(self.path(name + ".new"), self.path(name))

    def use(self, name):
        self.put(name + ".crt", name + ".key")

    def start(self, **config):
        self.use("a")
        server = UFTPTestServer(port=PORT, extra_config=dict({
            "CERTIFICATE_PATH": self.path("cert.pem"), "PRIVATE_CERTIFICATE_PATH": self.path("key.pem"), "MAXIMUM_LOG_FILES": 2}, **config))
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(PORT, login=False)
        code = c.cmd("AUTH TLS")[0]
        c.close()
        if code != 234:
            self.skipTest("no TLS in this build")
        with open(os.path.join(server.home, "f"), "wb") as f:
            f.write(b"content")
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(64 << 20)
        return server

    def log(self, server):
        folder, text = os.path.join(server.workdir, "log"), ""
        for name in os.listdir(folder):
            if name != "uftpLog.current":
                with open(os.path.join(folder, name), errors="replace") as f:
                    text += f.read()
        return text

    def reload(self, server, name, pid=None):
        """Until a new connection gets the certificate of that name."""
        os.kill(pid or server.process.pid, signal.SIGHUP)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.current(server) == self.der(name):
                return
            time.sleep(0.02)
        self.fail("the certificate is not the new one:\n" + self.log(server)[-1000:])

    def current(self, server):
        c = Client(server)
        c.close()
        return c.certificate


class NewCertificateTests(ReloadCase):
    def test_new_connections_have_the_new_certificate(self):
        server = self.start()
        self.assertEqual(self.current(server), self.der("a"))
        self.use("b")
        self.assertEqual(self.current(server), self.der("a"))           # not before the signal
        self.reload(server, "b")
        c = Client(server)
        self.assertEqual(c.certificate, self.der("b"))
        self.assertEqual(c.get("f"), (226, b"content", self.der("b")))

    def test_the_open_connections_go_on_with_theirs(self):
        server = self.start()
        c = Client(server)
        waiting = FtpControl(PORT, server.user, server.password)        # a clear one, that does AUTH later
        self.use("b")
        self.reload(server, "b")
        for _ in range(3):
            self.assertEqual(c.get("f"), (226, b"content", self.der("a")))
        waiting.cmd("AUTH TLS")
        waiting.sock = tls_client_context().wrap_socket(waiting.sock, server_hostname=HOST)
        self.assertEqual(waiting.sock.getpeercert(True), self.der("b"))
        waiting.close()

    def test_auth_again_on_an_open_connection(self):
        """CCC and a new AUTH: the new certificate, and the data connections with it."""
        server = self.start()
        c = Client(server)
        self.use("b")
        self.reload(server, "b")
        c.send("CCC")
        c.read_reply()
        c.close()
        self.assertTrue(server.is_running())
        self.assertEqual(Client(server).get("f"), (226, b"content", self.der("b")))

    def test_a_transfer_in_progress(self):
        server = self.start()
        c = Client(server)
        data = c.data()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        got = len(data.recv(1000))
        for name in "bab":
            self.use(name)
            self.reload(server, name)
        while True:
            part = data.recv(65536)
            if not part:
                break
            got += len(part)
        self.assertEqual(got, 64 << 20)
        self.assertEqual(c.read_reply()[0], 226)

    def test_the_session_of_before_is_still_resumed(self):
        server = self.start(TLS_REQUIRE_SESSION_REUSE="true")
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            context = tls_client_context()
            context.minimum_version = context.maximum_version = version
            c = Client(server, context=context)
            self.assertEqual(c.get("f", c.sock.session)[:2], (226, b"content"))
            self.use("b")
            self.reload(server, "b")
            for _ in range(2):
                self.assertEqual(c.get("f", c.sock.session)[:2], (226, b"content"))
            again = Client(server, context=context)
            self.assertEqual(again.get("f", again.sock.session)[:2], (226, b"content"))

    def test_a_protected_key(self):
        server = self.start(TLS_KEY_PASSWORD_FILE=self.path("secret"))
        self.put("b.crt", "b-protected.key")
        self.reload(server, "b")
        self.assertEqual(self.current(server), self.der("b"))


class NotValidTests(ReloadCase):
    REFUSED = "the new certificate is not used"

    def refused(self, server, reason):
        os.kill(server.process.pid, signal.SIGHUP)
        deadline = time.monotonic() + 5
        while reason not in self.log(server).rpartition(self.REFUSED)[2] and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIn(self.REFUSED, self.log(server))
        self.assertIn(reason, self.log(server).rpartition(self.REFUSED)[2])
        time.sleep(0.2)
        c = Client(server)
        self.assertEqual(c.certificate, self.der("a"))
        self.assertEqual(c.get("f"), (226, b"content", self.der("a")))
        c.close()

    def test_what_is_not_valid_changes_nothing(self):
        server = self.start()
        self.put("b.crt", "a.key")                                      # half way: the new certificate and the old key
        self.refused(server, "invalid private key")
        self.put("a.crt", "b.key")
        self.refused(server, "invalid private key")
        self.put("secret", "a.key")
        self.refused(server, "invalid certificate")
        self.put("b.crt", "b-protected.key")
        self.refused(server, "TLS_KEY_PASSWORD_FILE")                   # and it does not ask the terminal
        os.unlink(self.path("cert.pem"))
        self.refused(server, "not found")
        self.use("b")
        self.reload(server, "b")
        self.assertEqual(self.current(server), self.der("b"))

    def test_a_key_that_can_not_be_read(self):
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        server = self.start()
        self.use("b")
        os.chmod(self.path("key.pem"), 0)
        self.addCleanup(lambda: os.path.exists(self.path("key.pem")) and os.unlink(self.path("key.pem")))
        self.refused(server, "key")

    def test_the_password_is_gone(self):
        shutil.copy(self.path("secret"), self.path("password-copy"))
        server = self.start(TLS_KEY_PASSWORD_FILE=self.path("password-copy"))
        os.unlink(self.path("password-copy"))
        self.use("b")
        self.refused(server, "TLS_KEY_PASSWORD_FILE can not be read")


class SupervisorTests(ReloadCase):
    """RESPAWN_PROCESS: the signal goes to the supervisor, or to both."""

    def child(self, server):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with open("/proc/{0}/task/{0}/children".format(server.process.pid)) as f:
                children = f.read().split()
            if children:
                return int(children[0])
            time.sleep(0.05)
        self.fail("no server process")

    def connected(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection((HOST, PORT), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        self.fail("the server does not come back")

    def test_the_supervisor_passes_it_on_and_remembers_it(self):
        server = self.start(RESPAWN_PROCESS="true")
        self.use("b")
        self.reload(server, "b")
        self.assertEqual(self.current(server), self.der("b"))

        child = self.child(server)                                      # it crashes: the new one has the new certificate
        os.kill(child, signal.SIGKILL)
        while self.child(server) == child:
            time.sleep(0.05)
        self.connected()
        time.sleep(0.3)
        self.assertEqual(self.current(server), self.der("b"))
        self.use("c")
        self.reload(server, "c")
        self.assertEqual(self.current(server), self.der("c"))
        self.reload(server, "c", pid=self.child(server))                     # straight to the server

    def test_the_server_of_after_a_restart_stops_by_itself(self):
        """It had the pid of the server of before: a SIGTERM was passed on to a process that was not there any more."""
        server = self.start(RESPAWN_PROCESS="true", SHUTDOWN_GRACE_SECONDS=20)
        child = self.child(server)
        os.kill(child, signal.SIGKILL)
        while self.child(server) == child:
            time.sleep(0.05)
        self.connected()
        time.sleep(0.3)
        Client(server)
        child = self.child(server)
        os.kill(child, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while "supervisor: stop requested" not in self.log(server) and "uFTP stop requested" not in self.log(server) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIn("uFTP stop requested by SIGTERM", self.log(server))
        self.assertNotIn("supervisor: stop requested", self.log(server))


class DeployHookTests(ReloadCase):
    def test_the_certbot_hook(self):
        hook = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contrib", "certbot", "uftp-deploy-hook.sh")
        destination = self.path("deployed")
        os.mkdir(destination)
        for name in "ab":
            os.makedirs(self.path("live/" + name))
            shutil.copy(self.path(name + ".crt"), self.path("live/%s/fullchain.pem" % name))
            shutil.copy(self.path(name + ".key"), self.path("live/%s/privkey.pem" % name))

        def run(*arguments, lineage=None):
            environment = dict(os.environ, UFTP_TLS_DIR=destination, UFTP_RELOAD_CMD="kill -HUP %d" % pid)
            if lineage:
                environment["RENEWED_LINEAGE"] = self.path("live/" + lineage)
            return subprocess.run(["sh", hook, *arguments], env=environment, capture_output=True, text=True)

        pid = 0
        if os.geteuid() == 0:
            self.skipTest("as root it needs the group uftp")
        shutil.copy(self.path("a.crt"), os.path.join(destination, "fullchain.pem"))
        shutil.copy(self.path("a.key"), os.path.join(destination, "privkey.pem"))
        server = self.start(CERTIFICATE_PATH=os.path.join(destination, "fullchain.pem"), PRIVATE_CERTIFICATE_PATH=os.path.join(destination, "privkey.pem"))
        pid = server.process.pid

        def wait(name):
            deadline = time.monotonic() + 5
            while self.current(server) != self.der(name) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(self.current(server), self.der(name))

        self.assertIn("none chosen", run(lineage="b").stderr)           # two certificates on the host
        wait("a")
        self.assertEqual(run(self.path("live/b")).returncode, 0)
        wait("b")
        self.assertEqual(os.stat(os.path.join(destination, "privkey.pem")).st_mode & 0o777, 0o640)
        self.assertIn("ignored", run(lineage="a").stdout)
        for extension, name in (("crt", "fullchain"), ("key", "privkey")):
            shutil.copy(self.path("c." + extension), self.path("live/b/%s.pem" % name))
        self.assertEqual(run(lineage="b").returncode, 0)                # renewed
        wait("c")
        self.assertEqual(run(self.path("live/missing")).returncode, 2)


class LoadTests(ReloadCase):
    def test_many_reloads_under_load(self):
        server = self.start()
        stop, errors = threading.Event(), []

        def work():
            try:
                while not stop.is_set():
                    c = Client(server)
                    for _ in range(4):
                        code, content, _ = c.get("f")
                        assert (code, content) == (226, b"content"), code
                    c.cmd("QUIT")
                    c.close()
            except Exception as e:                                      # noqa: BLE001
                errors.append(repr(e))

        def measure():
            with open("/proc/%d/status" % server.process.pid) as f:
                rss = int(f.read().split("VmRSS:")[1].split()[0])
            return rss, len(os.listdir("/proc/%d/fd" % server.process.pid))

        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        first = None
        for i in range(200):
            self.use("ab"[i % 2])
            os.kill(server.process.pid, signal.SIGHUP)
            time.sleep(0.01)
            if i == 60:
                first = measure()
        last = measure()
        stop.set()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(server.is_running())
        if b"san" not in subprocess.run(["ldd", server.binary], capture_output=True).stdout:
            self.assertLess(last[0] - first[0], 6000)                   # KB: the contexts of before are freed
        self.use("c")
        self.reload(server, "c")
        self.assertEqual(self.current(server), self.der("c"))


class WithoutTlsTests(unittest.TestCase):
    def test_the_signal_does_not_stop_the_server(self):
        server = UFTPTestServer(port=PORT)
        self.addCleanup(server.stop)
        server.start()
        os.kill(server.process.pid, signal.SIGHUP)
        time.sleep(0.5)
        self.assertTrue(server.is_running())
        c = FtpControl(PORT, server.user, server.password)
        self.assertEqual(c.cmd("NOOP")[0], 200)
        c.close()


if __name__ == "__main__":
    unittest.main()
