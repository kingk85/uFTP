"""PAM_SERVICE_NAME: the PAM service uFTP asks to check the password of a system user (ENABLE_PAM_AUTH). It was always "sudo", written in the
code, so the policy of /etc/pam.d/sudo decided who could log in to the FTP server. The default stays "sudo" (installations that exist keep
working); the name can be changed, for example to "uftp" with a file /etc/pam.d/uftp of its own.

The build with PAM is not the default one: the tests run only if UFTP_PAM_BIN is the path of a uFTP built with PAM_SUPPORT_ENABLED
(make ENABLE_PAM_SUPPORT="-D PAM_SUPPORT_ENABLED" PAM_AUTH_LIB="-lpam"), and need a C compiler and the PAM headers. They take the place of
pam_start() with a small library loaded with LD_PRELOAD that writes the service name it is given to a file and refuses the login: no real PAM
configuration is read and no system user is needed.
Standalone:  UFTP_PAM_BIN=build-with-pam/uFTP python3 test/test_pam_service.py -v        Port: UFTP_PAM_SERVICE_PORT (default 2180)
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_PAM_SERVICE_PORT", "2180"))
PAM_BIN = os.environ.get("UFTP_PAM_BIN")

SHIM = r"""
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int pam_start(const char *service, const char *user, const struct pam_conv *conv, pam_handle_t **pamh)
{
    const char *path = getenv("UFTP_PAM_CAPTURE");
    FILE *file = path ? fopen(path, "a") : NULL;
    (void)conv; (void)pamh;
    if (getenv("UFTP_PAM_SLEEP")) sleep((unsigned)atoi(getenv("UFTP_PAM_SLEEP")));
    if (file) { fprintf(file, "%s|%s\n", service ? service : "(null)", user ? user : "(null)"); fclose(file); }
    return PAM_SYSTEM_ERR;
}
"""


class PamServiceTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not PAM_BIN or not os.path.isfile(PAM_BIN):
            raise unittest.SkipTest("UFTP_PAM_BIN is not set to a uFTP built with PAM")
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise unittest.SkipTest("no C compiler for the PAM capture library")
        cls.work = tempfile.mkdtemp(prefix="uftp-pam-shim-")
        source = os.path.join(cls.work, "shim.c")
        with open(source, "w") as f:
            f.write(SHIM)
        cls.shim = os.path.join(cls.work, "shim.so")
        result = subprocess.run([compiler, "-shared", "-fPIC", "-o", cls.shim, source], capture_output=True)
        if result.returncode != 0:
            raise unittest.SkipTest("the PAM capture library does not compile: " + result.stderr.decode()[:200])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(getattr(cls, "work", ""), ignore_errors=True)

    def capture(self):
        path = os.path.join(self.work, "capture-" + self.id().split(".")[-1])
        if os.path.exists(path):
            os.remove(path)
        return path

    def server(self, capture, **config):
        config.setdefault("ENABLE_PAM_AUTH", "true")
        server = UFTPTestServer(port=PORT, idle_timeout=60, binary=PAM_BIN, extra_config=config,
                                extra_env={"LD_PRELOAD": self.shim, "UFTP_PAM_CAPTURE": capture})
        self.addCleanup(server.stop)
        return server

    def attempt(self, server, user="someone"):
        server.start()
        c = FtpControl(PORT, login=False)
        self.addCleanup(c.close)
        c.cmd(f"USER {user}")
        self.assertEqual(c.cmd("PASS the-password")[0], 530)     # the library refuses: nobody logs in

    def services(self, capture, wanted=1, timeout=5):
        deadline = time.monotonic() + timeout
        while True:
            try:
                with open(capture) as f:
                    rows = [line.rstrip("\n").split("|", 1) for line in f]
            except OSError:
                rows = []
            if len(rows) >= wanted or time.monotonic() > deadline:
                return rows
            time.sleep(0.2)

    def test_too_many_checks_at_the_same_time_do_not_stop_the_server(self):
        """SLOW_JOBS_MAX (32) checks in progress: one more used to run in the control thread, with every client waiting."""
        server = UFTPTestServer(port=PORT, idle_timeout=60, binary=PAM_BIN, max_per_ip=100, max_connections=100,
                                extra_config={"ENABLE_PAM_AUTH": "true", "MAX_CONNECTION_TRY_PER_IP": 0},
                                extra_env={"LD_PRELOAD": self.shim, "UFTP_PAM_SLEEP": "4"})
        self.addCleanup(server.stop)
        server.start()
        clients = []
        for _ in range(34):
            c = FtpControl(PORT, login=False, timeout=20)
            self.addCleanup(c.close)
            self.assertEqual(c.cmd("USER someone")[0], 331)
            clients.append(c)
        other = FtpControl(PORT, login=False, timeout=20)
        self.addCleanup(other.close)
        for c in clients[:32]:
            c.send("PASS x")
        time.sleep(0.5)
        for c in clients[32:]:
            start = time.monotonic()
            self.assertEqual(c.cmd("PASS x")[0], 421)
            self.assertLess(time.monotonic() - start, 1)
            self.assertEqual(c.sock.recv(10), b"")               # closed: it tries again later
        start = time.monotonic()
        self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertLess(time.monotonic() - start, 1)
        for c in clients[:32]:
            self.assertEqual(c.read_reply()[0], 530)
        self.assertEqual(other.cmd("USER someone")[0], 331)      # there is room again
        self.assertEqual(other.cmd("PASS x")[0], 530)

    def test_the_default_service_is_sudo(self):
        capture = self.capture()
        self.attempt(self.server(capture))
        self.assertEqual(self.services(capture)[0], ["sudo", "someone"])

    def test_the_service_can_be_chosen(self):
        capture = self.capture()
        self.attempt(self.server(capture, PAM_SERVICE_NAME="uftp"))
        self.assertEqual(self.services(capture)[0], ["uftp", "someone"])

    def test_names_that_are_not_a_service_name_stop_the_server(self):
        for value in ("../etc/passwd", "a/b", ".hidden", "x" * 80):
            with self.subTest(value=value):
                server = self.server(self.capture(), PAM_SERVICE_NAME=value, MAXIMUM_LOG_FILES=1)
                try:
                    status = server.run_until_exit(timeout=4)
                    self.assertNotEqual(status, 0)
                    self.assertIn("PAM_SERVICE_NAME", server.read_log() + server.log_folder_text())
                finally:
                    server.stop()                              # the next value needs the port

    def test_the_users_of_the_file_are_not_asked_to_pam_when_it_is_off(self):
        capture = self.capture()
        server = self.server(capture, ENABLE_PAM_AUTH="false")
        server.start()
        c = FtpControl(PORT, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("NOOP")[0], 200)                 # the user of the file logs in
        self.assertEqual(self.services(capture, wanted=1, timeout=1), [])


if __name__ == "__main__":
    unittest.main()
