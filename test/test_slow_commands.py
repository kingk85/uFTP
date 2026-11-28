"""Slow commands do not stop the other clients: the checksum of a big file (HASH, XCRC, XMD5, XSHA1, XSHA256), STAT of a path, and the check of a password
with PAM run in a thread of their own. The control thread, which serves every client, goes on with the others; the client that asked waits for its reply, and its
replies stay in the order of its commands.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_slow_commands.py -v
The PAM part needs UFTP_PAM_BIN (a build with PAM) and a C compiler: a small library loaded with LD_PRELOAD takes the place of PAM and waits 2 seconds.
Environment overrides:  UFTP_BIN, UFTP_SLOW_PORT (default 2202)
"""
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory  # noqa: E402

PORT = int(os.environ.get("UFTP_SLOW_PORT", "2202"))
PAM_BIN = os.environ.get("UFTP_PAM_BIN")
MB = 1024 * 1024


class Latency(threading.Thread):
    """Asks NOOP over and over on its own connection: the slowest answer."""

    def __init__(self, server):
        super().__init__(daemon=True)
        self.client = FtpControl(PORT, server.user, server.password, timeout=20)
        self.stop = False
        self.worst = 0.0
        self.count = 0

    def run(self):
        while not self.stop:
            start = time.monotonic()
            self.client.cmd("NOOP")
            self.worst = max(self.worst, time.monotonic() - start)
            self.count += 1
            time.sleep(0.01)

    def finish(self):
        self.stop = True
        self.join(10)
        self.client.close()
        return self.worst


class SlowCommandTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT, idle_timeout=60, users=[("user", "pw"), ("other", "pw")],
                                    extra_config={"MAXIMUM_LOG_FILES": 1, "HASH_MAX_SIZE_MB": 2048})
        try:
            cls.server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        empty_directory(self.server.home)
        path = os.path.join(self.server.home, "big.bin")
        with open(path, "wb") as f:
            f.truncate(300 * MB)                     # a sparse file: nothing to write, but the checksum has to read all of it
        os.chmod(path, 0o666)
        with open(os.path.join(self.server.home, "small.txt"), "wb") as f:
            f.write(b"small")
        os.chmod(os.path.join(self.server.home, "small.txt"), 0o666)

    def login(self, user="user"):
        c = FtpControl(PORT, user, "pw", timeout=60)
        self.addCleanup(c.close)
        return c

    def timed(self, c, line):
        start = time.monotonic()
        reply = c.cmd(line)
        return reply, time.monotonic() - start

    # ---------------------------------------------------------------------------------
    def test_a_checksum_does_not_stop_the_other_clients(self):
        slow = self.login()
        watcher = Latency(self.server)
        watcher.start()
        time.sleep(0.3)
        reply, took = self.timed(slow, "XSHA256 big.bin")
        worst = watcher.finish()
        self.assertEqual(reply[0], 250, reply)
        self.assertGreater(took, 0.6, "the checksum was too fast to tell (the machine is quick: make the file bigger)")
        self.assertGreater(watcher.count, 10)
        # before: the NOOP of the other client waited for the whole checksum; now it is answered at once
        self.assertLess(worst, min(0.5, took / 2), f"the other client waited {worst:.2f} s during a checksum of {took:.2f} s")

    def test_the_reply_of_a_checksum_is_right(self):
        c = self.login()
        reply = c.cmd("XCRC small.txt")
        self.assertEqual((reply[0], reply[1].split()[1]), (250, "%08x" % __import__("zlib").crc32(b"small")))
        self.assertEqual(c.cmd("XMD5 big.bin")[1].split()[1], __import__("hashlib").md5(bytes(300 * MB)).hexdigest())

    def test_the_replies_stay_in_the_order_of_the_commands(self):
        c = self.login()
        c.send("XSHA256 big.bin\r\nNOOP\r\nPWD\r\nHASH small.txt\r\nNOOP")       # all at once, the first one is slow
        codes = [c.read_reply()[0] for _ in range(5)]
        self.assertEqual(codes, [250, 200, 257, 213, 200])

    def test_a_command_after_the_slow_one_waits_for_it(self):
        c = self.login()
        start = time.monotonic()
        c.send("XSHA256 big.bin")
        c.send("NOOP")
        first = c.read_reply()
        second = c.read_reply()
        self.assertEqual((first[0], second[0]), (250, 200))
        self.assertGreater(time.monotonic() - start, 0.5)

    def test_quit_after_a_slow_command(self):
        c = self.login()
        c.send("XMD5 big.bin\r\nQUIT")
        self.assertEqual(c.read_reply()[0], 250)
        self.assertEqual(c.read_reply()[0], 221)

    def test_a_client_that_leaves_during_a_checksum_does_not_hurt_the_server(self):
        for _ in range(3):
            c = FtpControl(PORT, self.server.user, self.server.password, timeout=20)
            c.send("XSHA256 big.bin")
            time.sleep(0.2)
            c.close()
        time.sleep(0.5)
        other = self.login("other")
        self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertEqual(other.cmd("XCRC small.txt")[0], 250)
        self.assertIsNone(self.server.process.poll())

    def test_several_clients_hash_at_the_same_time(self):
        results = []

        def run(user):
            c = FtpControl(PORT, user, "pw", timeout=60)
            results.append(c.cmd("XSHA1 big.bin")[0])
            c.close()

        threads = [threading.Thread(target=run, args=(u,)) for u in ("user", "other", "user", "other")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(results, [250] * 4)

    def test_stat_of_a_path_still_gives_its_reply(self):
        c = self.login()
        reply = c.cmd("STAT small.txt")
        self.assertEqual(reply[0], 213, reply)
        self.assertIn("small.txt", reply[1])
        self.assertEqual(c.cmd("STAT")[0], 211)               # without a path it is not slow
        self.assertEqual(c.cmd("STAT nothing-here")[0], 550)

    def test_a_refused_checksum_is_refused_as_before(self):
        c = self.login()
        for line, code in (("XSHA256 missing.bin", 550), ("HASH ../../etc/passwd", 550), ("XCRC", 501)):
            self.assertEqual(c.cmd(line)[0], code, line)


SHIM = r"""
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static char the_user[128];
int pam_start(const char *service, const char *user, const struct pam_conv *conv, pam_handle_t **pamh)
{
    (void)service; (void)conv;
    snprintf(the_user, sizeof(the_user), "%s", user ? user : "");
    *pamh = (pam_handle_t *)the_user;
    return PAM_SUCCESS;
}
int pam_authenticate(pam_handle_t *pamh, int flags)
{
    (void)pamh; (void)flags;
    sleep(2);                                          /* what PAM does after a wrong password, or with a slow module */
    const char *ok = getenv("UFTP_PAM_OK_USER");
    return (ok && strcmp(ok, the_user) == 0) ? PAM_SUCCESS : PAM_AUTH_ERR;
}
int pam_acct_mgmt(pam_handle_t *pamh, int flags) { (void)pamh; (void)flags; return PAM_SUCCESS; }
int pam_end(pam_handle_t *pamh, int status) { (void)pamh; (void)status; return PAM_SUCCESS; }
"""


class PamLoginTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not PAM_BIN or not os.path.isfile(PAM_BIN):
            raise unittest.SkipTest("UFTP_PAM_BIN is not set to a uFTP built with PAM")
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise unittest.SkipTest("no C compiler for the PAM library")
        cls.work = tempfile.mkdtemp(prefix="uftp-slowpam-")
        source = os.path.join(cls.work, "shim.c")
        with open(source, "w") as f:
            f.write(SHIM)
        cls.shim = os.path.join(cls.work, "shim.so")
        result = subprocess.run([compiler, "-shared", "-fPIC", "-o", cls.shim, source], capture_output=True)
        if result.returncode != 0:
            raise unittest.SkipTest("the PAM library does not compile: " + result.stderr.decode()[:200])
        cls.system_user = pwd.getpwuid(os.geteuid()).pw_name

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(getattr(cls, "work", ""), ignore_errors=True)

    def start(self, port=PORT + 1):
        server = UFTPTestServer(port=port, idle_timeout=60, binary=PAM_BIN,
                                extra_config={"MAXIMUM_LOG_FILES": 1, "ENABLE_PAM_AUTH": "true"},
                                extra_env={"LD_PRELOAD": self.shim, "UFTP_PAM_OK_USER": self.system_user})
        self.addCleanup(server.stop)
        server.start()
        return server

    def test_a_slow_pam_login_does_not_stop_the_others(self):
        server = self.start()
        slow = FtpControl(PORT + 1, login=False, timeout=20)
        self.addCleanup(slow.close)
        slow.cmd(f"USER {self.system_user}")
        other = FtpControl(PORT + 1, server.user, server.password, timeout=20)      # a user of the configuration file: no PAM
        self.addCleanup(other.close)
        slow.send("PASS anything")
        worst = 0.0
        start = time.monotonic()
        while time.monotonic() - start < 1.5:
            t = time.monotonic()
            self.assertEqual(other.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - t)
            time.sleep(0.02)
        self.assertLess(worst, 0.5, f"the other client waited {worst:.2f} s for the PAM check of someone else")
        self.assertEqual(slow.read_reply()[0], 230)                  # the system user is in, after its 2 seconds

    def test_a_wrong_pam_password_is_refused_and_the_next_command_waits(self):
        server = self.start(PORT + 2)
        c = FtpControl(PORT + 2, login=False, timeout=20)
        self.addCleanup(c.close)
        c.cmd("USER nobody-such-user")
        c.send("PASS wrong\r\nNOOP")
        self.assertEqual(c.read_reply()[0], 530)
        self.assertEqual(c.read_reply()[0], 200)
        self.assertIsNone(server.process.poll())

    def test_a_client_that_leaves_during_the_pam_check(self):
        server = self.start(PORT + 3)
        for _ in range(3):
            c = FtpControl(PORT + 3, login=False, timeout=5)
            c.cmd(f"USER {self.system_user}")
            c.send("PASS x")
            time.sleep(0.2)
            c.close()
        time.sleep(2.5)
        self.assertIsNone(server.process.poll())
        c = FtpControl(PORT + 3, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("NOOP")[0], 200)


if __name__ == "__main__":
    unittest.main()
