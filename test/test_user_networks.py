"""ALLOW_FROM_n and DENY_FROM_n: from where a user may log in.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_user_networks.py -v
Environment overrides: UFTP_BIN, UFTP_NETWORKS_PORT (default 2455).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_NETWORKS_PORT", "2455"))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

PROGRAM = r"""
#include <stdio.h>
#include <string.h>
#include "networkList.h"
int main(int argc, char **argv)
{
    networkType list[NETWORK_LIST_MAX];
    char error[200] = "";
    int count = networkListParse(argv[1], list, error, sizeof(error));
    if (count < 0) { printf("error %s\n", error); return 0; }
    printf("%d", count);
    for (int i = 2; i < argc; i++)
        printf(" %d", networkListHas(list, count, argv[i]));
    printf("\n");
    return 0;
}
"""


class ListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-networks-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        source, cls.program = os.path.join(cls.work, "p.c"), os.path.join(cls.work, "p")
        with open(source, "w") as f:
            f.write(PROGRAM)
        try:
            subprocess.run(["cc", "-Wall", "-Wextra", "-g", "-fsanitize=address,undefined", "-I", os.path.join(ROOT, "library"), source,
                            os.path.join(ROOT, "library", "networkList.c"), "-o", cls.program], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise unittest.SkipTest("no compiler: %s" % e)

    def run_list(self, text, *addresses):
        r = subprocess.run([self.program, text, *addresses], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout.strip()

    def test_matching(self):
        for text, yes, no in (
                ("10.0.0.0/8", ["10.0.0.0", "10.255.255.255", "::ffff:10.1.2.3"], ["9.255.255.255", "11.0.0.0", "::10.0.0.1", "2001:db8::1"]),
                ("192.0.2.7", ["192.0.2.7", "::ffff:192.0.2.7", "::ffff:c000:207"], ["192.0.2.6", "192.0.2.8"]),
                ("192.0.2.0/25", ["192.0.2.127"], ["192.0.2.128"]),
                ("192.0.2.64/27", ["192.0.2.64", "192.0.2.95"], ["192.0.2.63", "192.0.2.96"]),
                ("0.0.0.0/0", ["1.2.3.4", "::ffff:1.2.3.4"], ["::1", "2001:db8::1"]),
                ("::/0", ["::1", "2001:db8::1", "1.2.3.4"], []),
                ("2001:db8::/32", ["2001:db8::1", "2001:db8:ffff::"], ["2001:db9::", "32.1.13.184"]),
                ("2001:db8:0:8000::/49", ["2001:db8:0:8000::1", "2001:db8:0:ffff::1"], ["2001:db8:0:7fff::1"]),
                ("::1", ["::1"], ["::2", "127.0.0.1"]),
                ("::ffff:10.0.0.0/104", ["10.1.2.3"], ["11.0.0.1"]),
                ("10.0.0.1, 10.0.0.2,,2001:db8::1", ["10.0.0.1", "10.0.0.2", "2001:db8::1"], ["10.0.0.3"]),
                ("10.0.0.0/8 # the office", ["10.1.1.1"], ["192.0.2.1"]),
                ("10.0.0.0/8#x,0.0.0.0/0", ["10.1.1.1"], ["192.0.2.1"])):
            with self.subTest(text=text):
                self.assertEqual(self.run_list(text, *yes, *no).split()[1:], ["1"] * len(yes) + ["0"] * len(no))
        self.assertEqual(self.run_list("0.0.0.0/0,::/0", "", "x", "1.2.3", "fe80::1%eth0").split()[1:], ["0"] * 4)

    def test_not_valid(self):
        for text in ("", " ", ",", "#x", "x", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/", "10.0.0.0/8x", "10.0.0.0/8/8", "10.0.0.0/ 8", "10.0.0", "010.0.0.1/8",
                     "256.0.0.1", "2001:db8::/129", "2001:db8::/0032", "fe80::1%eth0", "192.168.1.5/24", "2001:db8::1/32", "10.0.0.0/255.0.0.0", "localhost",
                     "10.0.0.1 x", "10.0.0.0/8,10.0.0.1/8", "10.0.0.110.0.0.2", "1" * 900, ",".join(["10.0.0.1"] * 65)):
            with self.subTest(text=text[:40]):
                self.assertTrue(self.run_list(text).startswith("error "), text)
        self.assertEqual(self.run_list(",".join(["10.0.0.1"] * 64)), "64")


class LoginTests(unittest.TestCase):
    def start(self, users=("one", "two"), **config):
        server = UFTPTestServer(port=PORT, users=[(u, "pw-" + u) for u in users],
                                extra_config=dict({"MAX_CONNECTION_TRY_PER_IP": 0, "MAXIMUM_LOG_FILES": 2}, **config))
        self.addCleanup(server.stop)
        server.start()
        return server

    def login(self, user, password=None, host="127.0.0.1"):
        c = FtpControl(PORT, login=False, host=host, timeout=20)
        self.addCleanup(c.close)
        code = c.cmd("USER " + user)[0]
        self.assertEqual(code, 331)
        return c.cmd("PASS " + (password or "pw-" + user))

    def test_allow(self):
        server = self.start(ALLOW_FROM_0="127.0.0.0/8", ALLOW_FROM_1="192.0.2.0/24")
        self.assertEqual(self.login("one")[0], 230)
        refused = self.login("two")
        self.assertEqual(refused, self.login("two", "wrong"))                   # the same reply
        self.assertEqual(refused, self.login("nobody", "wrong"))
        self.assertEqual(refused[0], 530)
        self.assertIn("user two may not log in from this address", server.log_folder_text())

    def test_deny_wins(self):
        self.start(ALLOW_FROM_0="127.0.0.0/8", DENY_FROM_0="127.0.0.1", DENY_FROM_1="192.0.2.0/24")
        self.assertEqual(self.login("one")[0], 530)
        self.assertEqual(self.login("two")[0], 230)

    def test_ipv6(self):
        self.start(ALLOW_FROM_0="::1", ALLOW_FROM_1="127.0.0.1")
        try:
            self.assertEqual(self.login("one", host="::1")[0], 230)
        except OSError:
            self.skipTest("no IPv6")
        self.assertEqual(self.login("one")[0], 530)
        self.assertEqual(self.login("two")[0], 230)
        self.assertEqual(self.login("two", host="::1")[0], 530)

    def test_without_them_nothing_changes(self):
        self.start()
        self.assertEqual(self.login("one")[0], 230)

    def test_it_counts_as_a_failed_login(self):
        self.start(ALLOW_FROM_0="192.0.2.1", MAX_CONNECTION_TRY_PER_IP=2)
        for _ in range(2):
            self.assertIn("Invalid", self.login("one")[1])
        self.assertIn("blacklisted", self.login("two")[1])

    def test_hashed_passwords_take_the_same_time(self):
        r = subprocess.run([DEFAULT_BIN, "--hash-password", "--iterations", "400000"], input="right\n", capture_output=True, text=True)
        if r.returncode != 0:
            self.skipTest("no hashed passwords in this build")
        server = UFTPTestServer(port=PORT, users=[("here", r.stdout.strip()), ("there", r.stdout.strip())],
                                extra_config={"MAX_CONNECTION_TRY_PER_IP": 0, "ALLOW_FROM_1": "192.0.2.1"})
        self.addCleanup(server.stop)
        server.start()
        self.assertEqual(self.login("here", "right")[0], 230)

        def seconds(user):
            best = 99
            for _ in range(5):
                start = time.monotonic()
                self.assertEqual(self.login(user, "wrong" if user == "here" else "right")[0], 530)
                best = min(best, time.monotonic() - start)
            return best

        wrong, refused = seconds("here"), seconds("there")
        self.assertGreater(refused, wrong * 0.6)
        self.assertLess(refused, wrong * 1.7)

    def test_the_hook_does_not_let_the_user_in(self):
        work = tempfile.mkdtemp(prefix="uftp-networks-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        os.chmod(work, 0o755)
        hook = os.path.join(work, "hook")
        with open(hook, "w") as f:
            f.write("#!/bin/sh\necho called >> %s/called\necho home=%s\nexit 0\n" % (work, work))
        os.chmod(hook, 0o755)
        self.start(ALLOW_FROM_0="192.0.2.1", AUTH_HOOK=hook)
        self.assertEqual(self.login("one")[0], 530)
        self.assertFalse(os.path.exists(os.path.join(work, "called")))
        self.assertEqual(self.login("two")[0], 230)

    def test_the_users_file(self):
        work = tempfile.mkdtemp(prefix="uftp-networks-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        users = os.path.join(work, "users.cfg")
        with open(users, "w") as f:
            f.write("USER_0 = extra\nPASSWORD_0 = pw-extra\nHOME_0 = %s/\nALLOW_FROM_0 = 192.0.2.1\n" % work)
        os.chmod(users, 0o600)
        self.start(USERS_FILE=users)
        self.assertEqual(self.login("extra")[0], 530)
        self.assertEqual(self.login("one")[0], 230)

    def test_a_value_that_is_not_valid_stops_the_server(self):
        for name in ("ALLOW_FROM_0", "DENY_FROM_1"):
            for value in ("x", "10.0.0.1/8", "", '""', "10.0.0.1 10.0.0.2", "10.0.0.1\t10.0.0.2", "10.0.0.1," * 130):
                with self.subTest(name=name, value=value[:30]):
                    server = UFTPTestServer(port=PORT, users=[("one", "a"), ("two", "b")], extra_config={name: value})
                    self.addCleanup(server.stop)
                    self.assertEqual(server.run_until_exit(), 1)
                    self.assertIn(name, server.read_log())
                    server.stop()

    def test_split_users_takes_them(self):
        work = tempfile.mkdtemp(prefix="uftp-networks-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        config, users = os.path.join(work, "uftpd.cfg"), os.path.join(work, "users.cfg")
        with open(config, "w") as f:
            f.write("FTP_PORT = 21\nUSER_0 = a\nPASSWORD_0 = b\nHOME_0 = /tmp/\nALLOW_FROM_0 = 10.0.0.0/8\nDENY_FROM_0 = 10.0.0.1\n")
        r = subprocess.run([DEFAULT_BIN, "--split-users", "--apply", "--config", config, "--users-file", users], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(users) as f:
            text = f.read()
        self.assertIn("ALLOW_FROM_0 = 10.0.0.0/8", text)
        self.assertIn("DENY_FROM_0 = 10.0.0.1", text)
        with open(config) as f:
            self.assertNotIn("ALLOW_FROM_0", f.read())


if __name__ == "__main__":
    unittest.main()
