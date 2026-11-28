"""./uFTP --check: what the server would find at start.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_check.py -v
Environment overrides: UFTP_BIN, UFTP_CHECK_PORT (default 2465).
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402

BIN = os.path.abspath(DEFAULT_BIN)
PORT = int(os.environ.get("UFTP_CHECK_PORT", "2465"))


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-check-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        for name in ("home", "log"):
            os.mkdir(os.path.join(self.work, name))
        self.certificate(90)
        self.config = {"FTP_PORT": PORT, "LOG_FOLDER": self.work + "/log/", "MAXIMUM_LOG_FILES": 2, "CERTIFICATE_PATH": self.work + "/cert.pem",
                       "PRIVATE_CERTIFICATE_PATH": self.work + "/key.pem", "SINGLE_INSTANCE": "true", "DAEMON_MODE": "true", "RESPAWN_PROCESS": "true",
                       "USER_0": "u", "PASSWORD_0": "S3cret-pass", "HOME_0": self.work + "/home/"}

    def certificate(self, days):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", str(days), "-subj", "/CN=x",
                        "-keyout", self.work + "/key.pem", "-out", self.work + "/cert.pem"], check=True, capture_output=True)

    def check(self, named=False, **config):
        path = os.path.join(self.work, "other.cfg" if named else "uftpd.cfg")
        with open(path, "w") as f:
            for name, value in dict(self.config, **config).items():
                if value is not None:
                    f.write("%s = %s\n" % (name, value))
        os.chmod(path, 0o600)
        before = sorted(os.listdir(self.work)), os.listdir(self.work + "/log")
        r = subprocess.run([BIN, "--check"] + ([path] if named else []), cwd=self.work, capture_output=True, text=True, timeout=20)
        self.assertEqual((sorted(os.listdir(self.work)), os.listdir(self.work + "/log")), before)        # it writes nothing
        self.assertNotIn("S3cret-pass", r.stdout + r.stderr)
        return r.returncode, r.stdout + r.stderr

    def warned(self, text, **config):
        code, out = self.check(**config)
        self.assertEqual(code, 0, out)
        self.assertTrue(any(line.startswith("warning") and text in line for line in out.splitlines()), out)

    def refused(self, text, **config):
        code, out = self.check(**config)
        self.assertEqual(code, 1, out)
        self.assertIn(text, out)

    def check_text(self, text):
        path = os.path.join(self.work, "manual.cfg")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o600)
        r = subprocess.run([BIN, "--check", path], capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout + r.stderr

    def common_text(self):
        return "".join("%s = %s\n" % (name, value) for name, value in self.config.items()
                       if not name.startswith(("USER_", "PASSWORD_", "HOME_")))

    def tls(self):
        if "this uFTP has no TLS" in self.check()[1]:
            self.skipTest("no TLS in this build")

    def test_all_right(self):
        for named in (False, True):
            code, out = self.check(named)
            self.assertEqual(code, 0, out)
            self.assertNotIn("ERROR", out)
            self.assertIn("FTP_PORT %d can be opened" % PORT, out)

    def test_it_agrees_with_the_server(self):
        server = UFTPTestServer(port=PORT)
        self.addCleanup(server.stop)
        server.start()
        r = subprocess.run([BIN, "--check", os.path.join(server.workdir, "uftpd.cfg")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("is in use: is the server running already?", r.stdout)
        self.assertTrue(server.is_running())

    def test_the_configuration(self):
        self.refused("FTP_PORT must be a whole number", FTP_PORT="x")
        for value in ("0", "-1", "65536", "70000"):
            with self.subTest(FTP_PORT=value):
                self.refused("FTP_PORT must be between 1 and 65535", FTP_PORT=value)
        self.refused("IDLE_MAX_TIMEOUT must be 0 or more", IDLE_MAX_TIMEOUT="-1")
        self.refused("MIN_FREE_SPACE_MB must be 0 or more", MIN_FREE_SPACE_MB="-1")
        self.refused("MAXIMUM_LOG_FILES must be 0 or more", MAXIMUM_LOG_FILES="-1")
        for name in ("MAX_CONNECTION_NUMBER_PER_IP", "MAX_CONNECTION_PER_ACCOUNT", "MAX_CONNECTION_RATE_PER_IP",
                     "MAX_CONNECTION_TRY_PER_IP", "MAX_CONNECTION_PER_ACCOUNT_0"):
            with self.subTest(name=name):
                self.refused(name + " must be 0 or more", **{name: "-1"})
        for name in ("DAEMON_MODE", "SINGLE_INSTANCE", "RESPAWN_PROCESS", "PASV_PROMISCUOUS", "ENABLE_PAM_AUTH",
                     "FORCE_TLS", "TLS_REQUIRE_SESSION_REUSE", "SYSLOG_ENABLED", "LOG_TO_STDERR"):
            with self.subTest(name=name):
                self.refused(name + " must be true or false", **{name: "tru"})
        self.refused("ALLOW_FROM_0", ALLOW_FROM_0="10.0.0.1/8")
        self.warned("NOT_AN_OPTION", NOT_AN_OPTION=1)
        r = subprocess.run([BIN, "--check", self.work + "/missing"], cwd=self.work, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing", r.stderr)
        self.assertEqual(subprocess.run([BIN, "--check", "a", "b"], cwd=self.work, capture_output=True).returncode, 2)

    def test_the_certificate(self):
        self.tls()
        self.refused("TLS: certificate file not found", CERTIFICATE_PATH=self.work + "/missing")
        self.refused("TLS: private key file not found", PRIVATE_CERTIFICATE_PATH=self.work + "/missing")
        self.certificate(3)
        self.warned(" days: ")

    def test_the_homes_and_the_users(self):
        self.warned("home " + self.work + "/nothing", HOME_0=self.work + "/nothing")
        self.warned("the home is the whole disk", HOME_0="/")
        self.warned("the password is in plain text")
        self.warned("nobody can log in", USER_0=None, PASSWORD_0=None, HOME_0=None)
        self.warned("does not exist, root is used", USER_NAME_OWNER_0="nobody-like-this", GROUP_NAME_OWNER_0="nogroup-like-this")
        if os.geteuid() != 0:
            os.chmod(self.work + "/home", 0o555)
            self.warned("not writable")
            code, out = self.check(READ_ONLY_0="true")
            self.assertNotIn("not writable", out)
            os.chmod(self.work + "/home", 0o755)

    def test_users_with_gaps(self):
        text = self.common_text()
        for number, name in ((10, "ten"), (2, "two"), (0, "zero")):
            text += "USER_%d = %s\nPASSWORD_%d = pw\nHOME_%d = %s/home/\n" % (number, name, number, number, self.work)
        code, out = self.check_text(text)
        self.assertEqual(code, 0, out)
        places = [out.index("user " + name + ", home") for name in ("zero", "two", "ten")]
        self.assertEqual(places, sorted(places), out)                                     # the order is 0, 2, 10

        self.refused("USER_2 has no PASSWORD_2", USER_2="two", HOME_2=self.work + "/home/")
        self.refused("USER_2 has no HOME_2", USER_2="two", PASSWORD_2="pw")
        self.refused("PERMISSIONS_3", PERMISSIONS_3="list,download")
        self.refused("has no USER_4", UMASK_4="027")
        self.refused("without leading zeros", **{"USER_00": "zero", "PASSWORD_00": "pw", "HOME_00": self.work + "/home/"})
        self.refused("too big for a user", **{"USER_99999999999999999999": "toobig", "PASSWORD_99999999999999999999": "pw",
                                              "HOME_99999999999999999999": self.work + "/home/"})

    def test_a_user_line_twice(self):
        text = self.common_text()
        for password in ("one", "two"):
            text += "USER_0 = alice\nPASSWORD_0 = %s\nHOME_0 = %s/home/\n" % (password, self.work)
        code, out = self.check_text(text)
        self.assertEqual(code, 0, out)
        self.assertIn("USER_0 is more than once", out)
        self.assertEqual(out.count("user alice, home"), 1, out)

    def test_the_users_file_follows_the_same_rules(self):
        path = os.path.join(self.work, "users.cfg")
        with open(path, "w") as f:
            f.write("USER_0 = fileuser\nPASSWORD_0 = pw\nHOME_0 = %s/home/\nREAD_ONLY_4 = true\n" % self.work)
        os.chmod(path, 0o600)
        self.refused("READ_ONLY_4", USERS_FILE=path)

    def test_the_ports_and_the_log(self):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", PORT))
            s.listen(1)
            self.warned("is in use")
        if os.geteuid() != 0:
            with open("/proc/sys/net/ipv4/ip_unprivileged_port_start") as f:
                if int(f.read()) > 21:
                    self.refused("FTP_PORT 21 can not be opened", FTP_PORT=21)
        self.warned("ports for", RANDOM_PORT_START=40000, RANDOM_PORT_END=40003, MAXIMUM_ALLOWED_FTP_CONNECTION=50)
        self.warned("log folder", LOG_FOLDER=self.work + "/nothing/")

    def test_addresses_and_control_socket(self):
        self.refused("HEALTH_LISTEN_ADDRESS is not an address", HEALTH_PORT=PORT + 100, HEALTH_LISTEN_ADDRESS="not-an-ip")
        self.refused("CONTROL_SOCKET must be an absolute path", CONTROL_SOCKET="relative/control.sock")
        self.refused("CONTROL_SOCKET must be an absolute path", CONTROL_SOCKET="/" + "a" * 200)

    def test_requested_features_are_in_the_build(self):
        if "this uFTP has no TLS" in self.check()[1]:
            self.refused("FORCE_TLS is enabled but this uFTP has no TLS support", FORCE_TLS="true")

        code, out = self.check(ENABLE_PAM_AUTH="true")
        if "ENABLE_PAM_AUTH is enabled but this uFTP has no PAM support" in out:
            self.assertEqual(code, 1, out)
        else:
            self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
