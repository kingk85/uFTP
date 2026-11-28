"""A private key that is protected by a password: TLS_KEY_PASSWORD_FILE.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_key_password.py -v
Environment overrides: UFTP_BIN, UFTP_KEY_PORT (default 2386).
"""

import os
import pty
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_KEY_PORT", "2386"))
PASSWORD = "a Secret with spaces #=\"\\ è"


class KeyPasswordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-key-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("no openssl")
        probe = UFTPTestServer(port=PORT)
        probe.start()
        c = FtpControl(PORT, login=False)
        code = c.cmd("AUTH TLS")[0]
        c.close()
        probe.stop()
        if code != 234:
            raise unittest.SkipTest("no TLS in this build")
        cls.certificate, cls.plain = cls.path("cert.pem"), cls.path("plain.pem")
        cls.password = cls.write("password", PASSWORD + "\n")
        cls.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.plain, "-out", cls.certificate, "-days", "1", "-subj", "/CN=localhost")
        cls.keys = {"pkcs8": cls.path("pkcs8.pem"), "traditional": cls.path("traditional.pem")}
        cls.openssl("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", cls.plain, "-out", cls.keys["pkcs8"], "-passout", "file:" + cls.password)
        cls.openssl("rsa", "-aes256", "-traditional", "-in", cls.plain, "-out", cls.keys["traditional"], "-passout", "file:" + cls.password)
        for path in cls.keys.values():
            with open(path) as f:
                assert "ENCRYPTED" in f.read()

    @classmethod
    def path(cls, name):
        return os.path.join(cls.work, name)

    @classmethod
    def write(cls, name, content, mode=0o600):
        path = cls.path(name)
        with open(path, "wb") as f:
            f.write(content.encode() if isinstance(content, str) else content)
        os.chmod(path, mode)
        return path

    @staticmethod
    def openssl(*arguments):
        subprocess.run(["openssl", *arguments], check=True, capture_output=True)

    def server(self, key, **config):
        server = UFTPTestServer(port=PORT, extra_config=dict({"CERTIFICATE_PATH": self.certificate, "PRIVATE_CERTIFICATE_PATH": key,
                                                              "MAXIMUM_LOG_FILES": 2}, **config))
        self.addCleanup(server.stop)
        return server

    def works(self, server):
        server.start()
        c = FtpControl(PORT, server.user, server.password, login=False, timeout=5)
        self.addCleanup(c.close)
        c.start_tls()
        c.login()
        self.assertEqual(c.cmd("NOOP")[0], 200)
        return server

    def stops(self, key, **config):
        server = self.server(key, **config)
        status = server.run_until_exit(5)
        text = server.read_log() + server.log_folder_text()
        self.assertNotIn(status, (0, None))
        self.assertNotIn("Secret", text)
        self.assertNotIn("pass phrase", text)
        server.stop()
        return text

    def test_the_right_password(self):
        for kind, key in self.keys.items():
            with self.subTest(kind=kind):
                server = self.works(self.server(key, TLS_KEY_PASSWORD_FILE=self.password))
                self.assertNotIn("Secret", server.log_folder_text() + server.read_log())
                self.assertNotIn("Configuration: TLS_KEY", server.log_folder_text())
                server.stop()

    def test_the_ends_of_the_line(self):
        for end in ("", "\n", "\r\n", "\nanother line\n"):
            with self.subTest(end=end):
                server = self.works(self.server(self.keys["pkcs8"], TLS_KEY_PASSWORD_FILE=self.write("p", PASSWORD + end)))
                server.stop()

    def test_a_wrong_password(self):
        for kind, key in self.keys.items():
            text = self.stops(key, TLS_KEY_PASSWORD_FILE=self.write("p", "wrong Secret\n"))
            self.assertIn("TLS_KEY_PASSWORD_FILE", text, kind)
            self.assertIn("is not the password", text, kind)

    def test_no_password(self):
        for kind, key in self.keys.items():
            text = self.stops(key)
            self.assertIn("protected by a password", text, kind)
            self.assertIn("TLS_KEY_PASSWORD_FILE", text, kind)

    def test_it_never_asks_the_terminal(self):
        server = self.server(self.keys["pkcs8"])
        server._spawn = lambda check_port=True: None
        work = tempfile.mkdtemp(prefix="uftp-key-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        server.workdir = work
        with open(os.path.join(work, "uftpd.cfg"), "w") as f:
            f.write(server._config_text())
        os.makedirs(os.path.join(work, "log"), exist_ok=True)
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(work)
            os.execv(server.binary, [server.binary])
        deadline, status = time.monotonic() + 6, None
        output = b""
        while time.monotonic() < deadline:
            try:
                output += os.read(fd, 4096)
            except OSError:
                pass
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                break
            time.sleep(0.05)
        else:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            self.fail("it is waiting: %r" % output)
        os.close(fd)
        self.assertNotIn(b"pass phrase", output)
        self.assertNotEqual(status, 0)

    def test_a_file_that_is_not_there_or_is_empty(self):
        for name, path in (("missing", self.path("missing")), ("empty", self.write("empty", "")), ("blank", self.write("blank", "\n\n")),
                           ("folder", self.work), ("long", self.write("long", "x" * 2000))):
            with self.subTest(file=name):
                self.assertIn("TLS_KEY_PASSWORD_FILE", self.stops(self.keys["pkcs8"], TLS_KEY_PASSWORD_FILE=path))

    def test_a_key_without_a_password(self):
        self.works(self.server(self.plain, TLS_KEY_PASSWORD_FILE=self.password)).stop()
        self.works(self.server(self.plain)).stop()

    def test_a_key_of_another_certificate(self):
        other = self.path("other.pem")
        self.openssl("genpkey", "-algorithm", "RSA", "-aes-256-cbc", "-pass", "file:" + self.password, "-out", other)
        text = self.stops(other, TLS_KEY_PASSWORD_FILE=self.password)
        self.assertIn("invalid private key", text)
        self.assertNotIn("is not the password", text)

    def test_a_broken_key(self):
        self.assertIn("invalid private key", self.stops(self.write("broken", "this is not a key\n")))

    def test_who_can_read_the_file(self):
        for mode, said in ((0o600, False), (0o400, False), (0o640, False), (0o644, True), (0o660, True)):
            with self.subTest(mode=oct(mode)):
                server = self.works(self.server(self.keys["pkcs8"], TLS_KEY_PASSWORD_FILE=self.write("p", PASSWORD, mode)))
                time.sleep(0.3)
                self.assertEqual("Configuration: TLS_KEY_PASSWORD_FILE" in server.log_folder_text(), said)
                server.stop()
                os.chmod(self.path("p"), 0o600)

    def test_the_password_does_not_stay_in_memory(self):
        marker = "VeryUncommonMarker73519"
        key = self.path("marker.pem")
        self.openssl("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", self.plain, "-out", key, "-passout", "pass:" + marker)
        server = self.works(self.server(key, TLS_KEY_PASSWORD_FILE=self.write("m", marker + "\n"), RESPAWN_PROCESS="false"))
        found = 0
        try:
            with open("/proc/%d/maps" % server.process.pid) as maps, open("/proc/%d/mem" % server.process.pid, "rb") as memory:
                for line in maps:
                    region, permissions = line.split()[:2]
                    if "w" not in permissions:
                        continue
                    start, end = (int(x, 16) for x in region.split("-"))
                    try:
                        memory.seek(start)
                        found += memory.read(min(end - start, 1 << 26)).count(marker.encode())
                    except (OSError, ValueError, OverflowError):
                        pass
        except PermissionError:
            self.skipTest("the memory of the server can not be read")
        self.assertEqual(found, 0)


if __name__ == "__main__":
    unittest.main()
