"""The check of a hashed password runs in a thread of its own.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_password_jobs.py -v
Environment overrides: UFTP_BIN, UFTP_PASSWORD_PORT (default 2375), UFTP_PAM_BIN (a build with PAM).
"""

import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_PASSWORD_PORT", "2375"))
PAM_BIN = os.environ.get("UFTP_PAM_BIN")
SLOW = 4000000                          # iterations: about a second
FAST = 1000


def make_hash(password, iterations):
    result = subprocess.run([DEFAULT_BIN, "--hash-password", "--iterations", str(iterations)], input=password + "\n", capture_output=True, text=True)
    if result.returncode != 0:
        raise unittest.SkipTest("no hashed passwords in this build")
    return result.stdout.strip()


class Case(unittest.TestCase):
    iterations = SLOW

    @classmethod
    def setUpClass(cls):
        cls.hash = make_hash("right", cls.iterations)

    def start(self, **config):
        server = UFTPTestServer(port=PORT, users=[("hashed", self.hash), ("plain", "plainpw")], max_connections=100, max_per_ip=100,
                                extra_config=dict({"MAX_CONNECTION_TRY_PER_IP": 0}, **config))
        self.addCleanup(server.stop)
        server.start()
        return server

    def client(self, user=None):
        c = FtpControl(PORT, login=False, timeout=60)
        self.addCleanup(c.close)
        if user:
            self.assertEqual(c.cmd("USER " + user)[0], 331)
        return c

    def login(self, user, password):
        c = self.client(user)
        return c, c.cmd("PASS " + password)[0]


class SlowPasswordTests(Case):
    def served(self, other, seconds):
        worst, end = 0, time.monotonic() + seconds
        while time.monotonic() < end:
            start = time.monotonic()
            self.assertEqual(other.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - start)
            time.sleep(0.01)
        return worst

    def test_the_others_are_served(self):
        self.start()
        for user, password, code in (("hashed", "right", 230), ("hashed", "wrong", 530), ("nobody", "x", 530), ("plain", "wrong", 530)):
            with self.subTest(user=user, password=password):
                other, c = self.client(), self.client(user)
                c.send("PASS " + password)
                self.assertLess(self.served(other, 0.6), 0.25)
                self.assertEqual(c.read_reply()[0], code)

    def test_a_plain_password_does_not_wait(self):
        self.start()
        start = time.monotonic()
        self.assertEqual(self.login("plain", "plainpw")[1], 230)
        self.assertLess(time.monotonic() - start, 0.3)

    def test_the_commands_behind_are_answered_in_order(self):
        self.start()
        c = self.client("hashed")
        c.send("PASS right\r\nPWD\r\nNOOP")
        self.assertEqual([c.read_reply()[0] for _ in range(3)], [230, 257, 200])
        c = self.client("hashed")
        c.send("PASS wrong\r\nPWD\r\nPASS right\r\nPWD")
        self.assertEqual([c.read_reply()[0] for _ in range(4)], [530, 530, 230, 257])

    def test_the_client_goes_away(self):
        server = self.start()
        other = self.client()
        for _ in range(5):
            c = self.client("hashed")
            c.send("PASS right")
            c.close()
        self.assertLess(self.served(other, 1.5), 0.25)
        self.assertTrue(server.is_running())

    def test_login_timeout_during_the_check(self):
        self.start(LOGIN_TIMEOUT=1)
        self.assertEqual(self.login("hashed", "right")[1], 230)

    def test_too_many_at_the_same_time(self):
        self.start()
        other = self.client()
        clients = [self.client("hashed") for _ in range(35)]
        for c in clients:
            c.send("PASS right")
        time.sleep(0.3)
        start = time.monotonic()
        self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertLess(time.monotonic() - start, 1.5)           # the processors are all busy
        for c in clients:
            c.sock.settimeout(180)
        codes = [c.read_reply()[0] for c in clients]
        self.assertEqual((codes.count(230), codes.count(421)), (32, 3), codes)
        self.assertEqual(self.login("plain", "plainpw")[1], 230)
        self.assertEqual(self.login("hashed", "right")[1], 230)

    def test_the_lock_out_counts_the_checks_in_progress(self):
        """Ten passwords tried together are not ten tries: after the limit the answer does not say if a password is right."""
        server = self.start(MAX_CONNECTION_TRY_PER_IP=3, MAXIMUM_LOG_FILES=2)
        clients = [self.client("hashed") for _ in range(10)]
        for c in clients[:9]:
            c.send("PASS wrong")
        time.sleep(0.2)
        clients[9].send("PASS right")                            # the last one
        answers = [c.read_reply() for c in clients]
        self.assertTrue(all(code in (530,) for code, _ in answers[:9]))
        refused = sum("Invalid username or password" in text for _, text in answers)
        self.assertLessEqual(refused, 3)
        time.sleep(0.4)
        self.assertEqual(server.log_folder_text().count("login failed for user hashed"), refused)

    def test_the_connections_of_the_account(self):
        self.start(MAX_CONNECTION_PER_ACCOUNT=2)
        clients = [self.client("hashed") for _ in range(5)]
        for c in clients:
            c.send("PASS right")
        codes = sorted(c.read_reply()[0] for c in clients)
        self.assertEqual(codes, [230, 230, 530, 530, 530])


class FastPasswordTests(Case):
    iterations = 200000

    def test_the_time_does_not_say_which_names_exist(self):
        self.start()
        times = {}
        for _ in range(8):
            for user in ("hashed", "nobody", "plain"):
                c = self.client(user)
                start = time.monotonic()
                self.assertEqual(c.cmd("PASS wrong")[0], 530)
                times.setdefault(user, []).append(time.monotonic() - start)
        medians = {u: statistics.median(t) for u, t in times.items()}
        self.assertLess(max(medians.values()) - min(medians.values()), 0.6 * max(medians.values()), medians)
        self.assertGreater(min(medians.values()), 0.02)

    def test_a_blocked_name_is_in_the_log_once(self):
        server = self.start(BLOCK_USER_0="bad", MAXIMUM_LOG_FILES=2)
        self.assertEqual(self.login("bad", "x")[1], 530)
        time.sleep(0.4)
        self.assertEqual(server.log_folder_text().count("user bad is blocked"), 1)

    def test_many_logins(self):
        self.start()
        errors = []

        def work(n):
            for i in range(6):
                good = (n + i) % 2 == 0
                c, code = self.login("hashed", "right" if good else "wrong%d" % i)
                if code != (230 if good else 530):
                    errors.append((n, i, code))
                c.close()

        threads = [threading.Thread(target=work, args=(n,)) for n in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class HookTests(Case):
    iterations = FAST

    def hook(self, text):
        work = tempfile.mkdtemp(prefix="uftp-password-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        path = os.path.join(work, "hook.sh")
        count = os.path.join(work, "count")
        with open(path, "w") as f:
            f.write("#!/bin/sh\necho x >> %s\ncat >/dev/null\n%s\n" % (count, text))
        os.chmod(path, 0o755)
        return path, count

    def calls(self, count):
        with open(count) as f:
            return len(f.read().split())

    def test_a_login_that_the_hook_refuses(self):
        """The hook, then the empty check of the password: the hook is called once."""
        path, count = self.hook("exit 1")
        self.start(AUTH_HOOK=path)
        c, code = self.login("nobody", "x")
        self.assertEqual(code, 530)
        self.assertEqual(self.calls(count), 1)
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_a_login_that_the_hook_accepts(self):
        path, count = self.hook("echo home=/tmp")
        self.start(AUTH_HOOK=path)
        c, code = self.login("nobody", "x")
        self.assertEqual((code, c.cmd("PWD")[0]), (230, 257))
        self.assertEqual(self.calls(count), 1)

    def test_a_user_of_the_file_is_not_asked_to_the_hook(self):
        path, count = self.hook("echo home=/tmp")
        self.start(AUTH_HOOK=path)
        self.assertEqual(self.login("hashed", "wrong")[1], 530)
        self.assertEqual(self.login("hashed", "right")[1], 230)
        self.assertFalse(os.path.exists(count))

    @unittest.skipUnless(PAM_BIN and os.path.isfile(PAM_BIN), "UFTP_PAM_BIN is not set to a uFTP built with PAM")
    def test_pam_then_the_hook_then_the_password(self):
        shim = os.path.join(tempfile.mkdtemp(prefix="uftp-password-"), "shim")
        self.addCleanup(shutil.rmtree, os.path.dirname(shim), ignore_errors=True)
        calls = shim + ".calls"
        with open(shim + ".c", "w") as f:
            f.write('#include <security/pam_appl.h>\n#include <stdio.h>\nint pam_start(const char *s, const char *u, const struct pam_conv *c, pam_handle_t **h)\n'
                    '{ FILE *f = fopen("%s", "a"); if (f) { fputs("x\\n", f); fclose(f); } return PAM_SYSTEM_ERR; }\n' % calls)
        if subprocess.run(["cc", "-shared", "-fPIC", "-o", shim + ".so", shim + ".c"], capture_output=True).returncode != 0:
            self.skipTest("no compiler")
        for text, code in (("exit 1", 530), ("echo home=/tmp", 230)):
            with self.subTest(hook=text):
                path, count = self.hook(text)
                if os.path.exists(calls):
                    os.remove(calls)
                server = UFTPTestServer(port=PORT, users=[("hashed", self.hash), ("plain", "plainpw")], binary=PAM_BIN, extra_env={"LD_PRELOAD": shim + ".so"},
                                        extra_config={"MAX_CONNECTION_TRY_PER_IP": 0, "ENABLE_PAM_AUTH": "true", "AUTH_HOOK": path})
                server.start()
                try:
                    c = FtpControl(PORT, login=False, timeout=10)
                    self.addCleanup(c.close)
                    c.cmd("USER nobody")
                    self.assertEqual(c.cmd("PASS x")[0], code)
                    self.assertEqual((self.calls(calls), self.calls(count)), (1, 1))     # each one asked once
                    c2 = FtpControl(PORT, login=False, timeout=10)
                    self.addCleanup(c2.close)
                    c2.cmd("USER hashed")
                    self.assertEqual(c2.cmd("PASS right")[0], 230)
                    self.assertEqual(self.calls(count), 1)
                finally:
                    server.stop()


if __name__ == "__main__":
    unittest.main()
