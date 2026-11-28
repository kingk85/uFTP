"""AUTH_HOOK: a program that checks the users the configuration does not know . The contract: https://www.uftpserver.com/docs/auth-hook/

  AUTH_HOOK = /path/program   AUTH_HOOK_TIMEOUT_SECONDS = 5   AUTH_HOOK_MAX_PARALLEL = 4     (off without AUTH_HOOK)

  stdin: "name\\npassword\\n". Exit 0 = accepted (stdout: home=, owner_user=, owner_group=, permissions=, readonly=1, max_connections=, max_download_speed=,
  max_upload_speed=); exit 1 = refused; anything else (does not start, time over, crash) = not available: the client gets the 530 of a wrong password.
  It is the LAST step: a name that PAM or the configuration knows is never given to the hook.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_auth_hook.py -v
Environment overrides:  UFTP_BIN, UFTP_HOOK_PORT (default 2204)
"""
import json
import os
import pwd
import grp
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_HOOK_PORT", "2204"))

HOOK = r'''#!/usr/bin/env python3
import json, os, sys, time
base = os.path.dirname(os.path.abspath(__file__))
fds = sorted(os.listdir("/proc/self/fd"))                    # first of all: what the hook inherited
name = sys.stdin.readline().rstrip("\n")
password = sys.stdin.readline().rstrip("\n")
with open(os.path.join(base, "calls.log"), "a") as f:
    f.write(name + "\n")
with open(os.path.join(base, "environment.json"), "w") as f:
    json.dump({"argv": sys.argv, "env": dict(os.environ), "fds": fds, "pgid_is_leader": os.getpgrp() == os.getpid()}, f)
if name == "crash":
    sys.stderr.write("the database is down\n")
    sys.exit(7)
if name == "slow":
    time.sleep(float(os.environ.get("HOOK_SLOW", "30")))
    sys.exit(0)
if name == "child":
    import subprocess
    p = subprocess.Popen(["sleep", "300"])
    with open(os.path.join(base, "child.pid"), "w") as f:
        f.write(str(p.pid))
    sys.exit(1)
with open(os.path.join(base, "users.json")) as f:
    users = json.load(f)
user = users.get(name)
if user is None or user.get("password") != password:
    sys.stderr.write("no such user or wrong password\n")
    sys.exit(1)
for key, value in user.get("attributes", {}).items():
    print("%s=%s" % (key, value))
sys.stdout.write(user.get("raw", ""))
sys.exit(0)
'''


class HookBase(unittest.TestCase):
    config = {}

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-hook-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        os.chmod(self.work, 0o755)
        self.hook = os.path.join(self.work, "hook.py")
        with open(self.hook, "w") as f:
            f.write(HOOK)
        os.chmod(self.hook, 0o755)
        self.homes = {}
        for name in ("alice", "bob", "carol"):
            home = os.path.join(self.work, "home-" + name)
            os.mkdir(home)
            os.chmod(home, 0o777)
            self.homes[name] = home
        self.set_users({
            "alice": {"password": "alicepw", "attributes": {"home": self.homes["alice"]}},
            "bob": {"password": "bobpw", "attributes": {"home": self.homes["bob"], "readonly": "1"}},
        })

    def set_users(self, users):
        with open(os.path.join(self.work, "users.json"), "w") as f:
            json.dump(users, f)

    def calls(self):
        try:
            with open(os.path.join(self.work, "calls.log")) as f:
                return f.read().split()
        except OSError:
            return []

    def server(self, port=PORT, hook=True, **config):
        settings = {"MAXIMUM_LOG_FILES": 1}
        if hook:
            settings["AUTH_HOOK"] = self.hook
        settings.update(self.config)
        settings.update(config)
        server = UFTPTestServer(port=port, idle_timeout=60, extra_config=settings)
        self.addCleanup(server.stop)
        return server

    def attempt(self, server, user, password, port=PORT):
        c = FtpControl(port, login=False, timeout=15)
        self.addCleanup(c.close)
        c.cmd(f"USER {user}")
        return c, c.cmd(f"PASS {password}")[0]


class HookTests(HookBase):

    def test_a_user_of_the_hook_logs_in_and_works_in_its_home(self):
        server = self.server()
        server.start()
        c, code = self.attempt(server, "alice", "alicepw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR mine.txt", c.pasv(), b"hello"), 226)
        with open(os.path.join(self.homes["alice"], "mine.txt"), "rb") as f:
            self.assertEqual(f.read(), b"hello")
        self.assertEqual(c.cmd("PWD")[0], 257)

    def test_wrong_password_and_unknown_user_are_refused_the_same_way(self):
        server = self.server()
        server.start()
        a = self.attempt(server, "alice", "wrong")
        b = self.attempt(server, "nobody", "whatever")
        self.assertEqual((a[1], b[1]), (530, 530))
        self.assertEqual(a[0].cmd("PWD")[0], 530)

    def test_the_attributes_of_the_answer_are_used(self):
        server = self.server()
        server.start()
        c, code = self.attempt(server, "bob", "bobpw")                     # readonly=1
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR x.txt", c.pasv(), b"x"), 550)
        self.assertEqual(c.cmd("PWD")[0], 257)

    def test_permissions_connections_and_speed_attributes(self):
        self.set_users({"dan": {"password": "pw", "attributes": {"home": self.homes["alice"], "permissions": "list,upload", "max_connections": "1",
                                                              "max_download_speed": "100", "unknown_key": "ignored"}}})
        server = self.server()
        server.start()
        c, code = self.attempt(server, "dan", "pw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR new.txt", c.pasv(), b"data"), 226)        # upload: yes
        data = c.pasv()
        self.assertEqual(c.cmd("RETR new.txt")[0], 550)                         # download: no
        data.close()
        _, second = self.attempt(server, "dan", "pw")
        self.assertEqual(second, 530)                                           # max_connections=1: the account is full

    def test_the_owner_of_the_new_files(self):
        owner = pwd.getpwuid(os.geteuid()).pw_name
        group = grp.getgrgid(os.getegid()).gr_name
        self.set_users({"erin": {"password": "pw", "attributes": {"home": self.homes["alice"], "owner_user": owner, "owner_group": group}}})
        server = self.server()
        server.start()
        c, code = self.attempt(server, "erin", "pw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR owned.txt", c.pasv(), b"x"), 226)
        info = os.stat(os.path.join(self.homes["alice"], "owned.txt"))
        self.assertEqual((info.st_uid, info.st_gid), (os.geteuid(), os.getegid()))

    def test_users_change_without_a_restart(self):
        server = self.server()
        server.start()
        self.assertEqual(self.attempt(server, "frank", "pw")[1], 530)
        self.set_users({"frank": {"password": "pw", "attributes": {"home": self.homes["carol"]}}})
        self.assertEqual(self.attempt(server, "frank", "pw")[1], 230)          # added: in
        self.set_users({})
        self.assertEqual(self.attempt(server, "frank", "pw")[1], 530)          # removed: out

    def test_the_hook_is_the_last_step_a_known_name_never_reaches_it(self):
        server = UFTPTestServer(port=PORT, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "AUTH_HOOK": self.hook, "BLOCK_USER_0": "blocked"})
        self.addCleanup(server.stop)
        server.start()
        self.assertEqual(self.attempt(server, server.user, server.password)[1], 230)     # a user of the configuration
        self.assertEqual(self.attempt(server, server.user, "wrong")[1], 530)              # its wrong password: not given to the hook
        self.assertEqual(self.attempt(server, "blocked", "alicepw")[1], 530)              # a blocked name: not given to the hook either
        self.assertEqual(self.calls(), [])

    def test_a_hook_that_fails_lets_nobody_in_and_the_local_users_still_work(self):
        server = self.server()
        server.start()
        self.assertEqual(self.attempt(server, "crash", "x")[1], 530)
        self.assertEqual(self.attempt(server, server.user, server.password)[1], 230)
        deadline = time.monotonic() + 3
        while "not available" not in server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        text = server.log_folder_text()
        self.assertIn("authentication hook is not available", text)
        self.assertIn("the database is down", text)              # the first line of its stderr

    def test_a_hook_that_does_not_answer_is_killed(self):
        server = self.server(AUTH_HOOK_TIMEOUT_SECONDS=1)
        server.start()
        start = time.monotonic()
        code = self.attempt(server, "slow", "x")[1]
        took = time.monotonic() - start
        self.assertEqual(code, 530)
        self.assertGreater(took, 0.8)
        self.assertLess(took, 3.0)
        time.sleep(0.3)
        out = subprocess.run(["pgrep", "-f", self.hook], capture_output=True, text=True).stdout.split()
        self.assertEqual(out, [], "the hook is still running")

    def test_a_slow_hook_does_not_stop_the_other_clients(self):
        server = self.server(AUTH_HOOK_TIMEOUT_SECONDS=3)
        server.start()
        other = FtpControl(PORT, server.user, server.password, timeout=10)
        self.addCleanup(other.close)
        slow = FtpControl(PORT, login=False, timeout=15)
        self.addCleanup(slow.close)
        slow.cmd("USER slow")
        slow.send("PASS x")
        worst = 0.0
        start = time.monotonic()
        while time.monotonic() - start < 2.0:
            t = time.monotonic()
            self.assertEqual(other.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - t)
            time.sleep(0.02)
        self.assertLess(worst, 0.5)
        self.assertEqual(slow.read_reply()[0], 530)

    def test_nothing_secret_reaches_the_hook_except_by_stdin(self):
        server = self.server()
        server.start()
        self.assertEqual(self.attempt(server, "alice", "alicepw")[1], 230)
        with open(os.path.join(self.work, "environment.json")) as f:
            seen = json.load(f)
        self.assertEqual(seen["argv"][1:], ["auth"])
        self.assertNotIn("alicepw", json.dumps(seen))              # not in the arguments, not in the environment
        self.assertEqual(sorted(seen["env"].keys() - {"LC_CTYPE"}), ["LANG", "PATH", "UFTP_CLIENT_IP", "UFTP_HOOK_VERSION"])
        self.assertIn("127.0.0.1", seen["env"]["UFTP_CLIENT_IP"])
        self.assertTrue(seen["pgid_is_leader"])                    # a process group of its own
        extra = [fd for fd in seen["fds"] if fd not in ("0", "1", "2")]
        self.assertLessEqual(len(extra), 1, f"the hook inherited descriptors: {seen['fds']}")   # one is the listing of /proc/self/fd itself

    def test_what_the_hook_left_behind_is_killed(self):
        server = self.server()
        server.start()
        self.attempt(server, "child", "x")
        time.sleep(0.5)
        with open(os.path.join(self.work, "child.pid")) as f:
            pid = int(f.read())
        alive = os.path.exists(f"/proc/{pid}") and "Z" not in open(f"/proc/{pid}/stat").read().split(")")[-1][:3]
        self.assertFalse(alive, "a process of the hook is still there")

    def test_too_many_hooks_at_the_same_time(self):
        server = self.server(AUTH_HOOK_MAX_PARALLEL=1, AUTH_HOOK_TIMEOUT_SECONDS=3)
        server.start()
        first = FtpControl(PORT, login=False, timeout=15)
        self.addCleanup(first.close)
        first.cmd("USER slow")
        first.send("PASS x")
        time.sleep(0.4)
        start = time.monotonic()
        code = self.attempt(server, "alice", "alicepw")[1]
        self.assertEqual(code, 530)                                # the second one does not wait for a free place
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertEqual(first.read_reply()[0], 530)
        self.assertEqual(self.attempt(server, "alice", "alicepw")[1], 230)       # and later it works

    def test_replies_stay_in_order(self):
        server = self.server()
        server.start()
        c = FtpControl(PORT, login=False, timeout=15)
        self.addCleanup(c.close)
        c.cmd("USER alice")
        c.send("PASS alicepw\r\nPWD\r\nNOOP")
        self.assertEqual([c.read_reply()[0] for _ in range(3)], [230, 257, 200])

    def test_a_client_that_leaves_during_the_hook(self):
        server = self.server(AUTH_HOOK_TIMEOUT_SECONDS=2)
        server.start()
        for _ in range(3):
            c = FtpControl(PORT, login=False, timeout=5)
            c.cmd("USER slow")
            c.send("PASS x")
            time.sleep(0.2)
            c.close()
        time.sleep(2.5)
        self.assertIsNone(server.process.poll())
        self.assertEqual(self.attempt(server, "alice", "alicepw")[1], 230)

    def test_invalid_attributes_refuse_the_login(self):
        bad = {
            "relative": {"home": "relative/path"},
            "missing": {"home": "/no/such/folder"},
            "nohome": {"readonly": "1"},
            "badperm": {"home": self.homes["alice"], "permissions": "list,fly"},
            "both": {"home": self.homes["alice"], "permissions": "list", "readonly": "1"},
            "ghost": {"home": self.homes["alice"], "owner_user": "no-such-user-xyz", "owner_group": "root"},
            "half": {"home": self.homes["alice"], "owner_user": "root"},
            "number": {"home": self.homes["alice"], "max_connections": "many"},
        }
        self.set_users({name: {"password": "pw", "attributes": attributes} for name, attributes in bad.items()})
        server = self.server()
        server.start()
        for name in bad:
            self.assertEqual(self.attempt(server, name, "pw")[1], 530, name)

    # ---- everything that a user of the configuration can have ----
    def answers(self, **attributes):
        return {"password": "pw", "attributes": dict({"home": self.homes["alice"]}, **attributes)}

    def check_logins(self, users, expected, **config):
        self.set_users(users)
        server = self.server(MAX_CONNECTION_TRY_PER_IP=0, MAX_CONNECTION_NUMBER_PER_IP=50, **config)
        server.start()
        self.assertEqual({name: self.attempt(server, name, "pw")[1] for name in users}, expected)
        return server

    def test_from_where_a_user_may_log_in(self):
        users = {
            "in": self.answers(allow_from="10.0.0.0/8, 127.0.0.0/8"),
            "out": self.answers(allow_from="10.0.0.0/8,2001:db8::/32"),
            "denied": self.answers(deny_from="127.0.0.1"),
            "notdenied": self.answers(deny_from="192.0.2.0/24"),
            "denywins": self.answers(allow_from="127.0.0.0/8", deny_from="127.0.0.1"),
            "free": self.answers(),
        }
        server = self.check_logins(users, {"in": 230, "out": 530, "denied": 530, "notdenied": 230, "denywins": 530, "free": 230})
        c, _ = self.attempt(server, "out", "pw")
        wrong, _ = self.attempt(server, "out", "wrong")
        self.assertEqual(c.cmd("PWD")[0], 530)                                  # really not logged in
        replies = []
        for password in ("pw", "wrong"):                                        # the two replies do not tell which one it was
            k, _ = self.attempt(server, "free", "wrong")
            k.cmd("USER out")
            replies.append(k.cmd("PASS " + password))
        self.assertEqual(replies[0], replies[1])
        self.assertIn("user out may not log in from this address", server.log_folder_text())

    def test_an_address_that_is_not_allowed_counts_as_a_failed_login(self):
        self.set_users({"out": self.answers(allow_from="10.0.0.0/8")})
        server = self.server()
        server.start()
        self.assertEqual(self.attempt(server, "out", "pw")[1], 530)
        self.assertIn("login failed for user out", server.log_folder_text())

    def test_the_umask(self):
        users = {"strict": self.answers(umask="077"), "group": self.answers(umask="027"), "general": self.answers()}
        self.set_users(users)
        server = self.server(UMASK="002")
        server.start()
        for name, mask in (("strict", 0o077), ("group", 0o027), ("general", 0o002)):
            c, code = self.attempt(server, name, "pw")
            self.assertEqual(code, 230)
            self.assertEqual(c.upload("STOR f-" + name, c.pasv(), b"x"), 226)
            self.assertEqual(c.cmd("MKD d-" + name)[0], 257)
            home = self.homes["alice"]
            self.assertEqual(os.stat(os.path.join(home, "f-" + name)).st_mode & 0o777, 0o666 & ~mask, name)
            self.assertEqual(os.stat(os.path.join(home, "d-" + name)).st_mode & 0o777, 0o777 & ~mask, name)

    def test_the_mask_does_not_stay_for_the_next_user(self):
        self.set_users({"strict": self.answers(umask="077"), "general": self.answers()})
        server = self.server(UMASK="002")
        server.start()
        c, _ = self.attempt(server, "strict", "pw")
        c.cmd("USER general")
        self.assertEqual(c.cmd("PASS pw")[0], 230)
        self.assertEqual(c.upload("STOR next", c.pasv(), b"x"), 226)
        self.assertEqual(os.stat(os.path.join(self.homes["alice"], "next")).st_mode & 0o777, 0o664)

    def test_values_that_are_not_valid_refuse_the_login(self):
        bad = {"allow_from": ("", " ", "10.0.0.0/33", "here", "127.0.0.1/8", "127.0.0.0/8,x", ",".join("10.0.%d.1" % i for i in range(65))),
               "deny_from": ("", "10.0.0.0/", "192.0.2.1;192.0.2.2"),
               "umask": ("", "8", "abc", "-1", "0777", "700", "027x", "0o27")}
        users = {}
        for key, values in bad.items():
            for i, value in enumerate(values):
                users["%s%d" % (key[0], i)] = self.answers(**{key: value})
        server = self.check_logins(users, {name: 530 for name in users}, LOGIN_TIMEOUT=0)
        for key in bad:
            self.assertIn(key + "=", server.log_folder_text())

    def test_a_restriction_is_not_lost(self):
        """Spaces around the key, a line that is too far, an answer that is too long, a key given twice: never more rights than meant."""
        home = "home=%s\n" % self.homes["alice"]
        out = "allow_from=10.0.0.0/8\n"
        raw = {
            "spaces": home + "allow_from = 10.0.0.0/8\n",
            "tab": home + "allow_from\t=\t10.0.0.0/8\n",
            "carriage": home + "allow_from=10.0.0.0/8\r\n",
            "noend": home + "allow_from=10.0.0.0/8",
            "far": home + "# a comment\n" * 40 + out,
            "long": home + "unknown=" + "x" * 9000 + "\n" + out,
            "twice": home + out + "allow_from=127.0.0.0/8\n",
            "permtwice": home + "permissions=list\npermissions=all\n",
        }
        self.check_logins({name: {"password": "pw", "raw": text} for name, text in raw.items()}, {name: 530 for name in raw})

    def test_spaces_do_not_refuse_what_is_allowed(self):
        raw = "home = %s\nallow_from = 127.0.0.0/8 , 10.0.0.0/8\numask = 027\npermissions = list,upload\n" % self.homes["alice"]
        self.check_logins({"ok": {"password": "pw", "raw": raw}}, {"ok": 230})

    def test_a_refused_hook_login_counts_as_a_failed_login(self):
        server = self.server(MAX_CONNECTION_TRY_PER_IP=50)
        server.start()
        replies = [self.attempt(server, "alice", "wrong")[1] for _ in range(12)]
        self.assertEqual(replies[0], 530)
        text = server.log_folder_text()
        self.assertIn("login failed for user alice", text)


class StartupTests(HookBase):

    def stops(self, hook_path):
        server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "AUTH_HOOK": hook_path})
        self.addCleanup(server.stop)
        try:
            status = server.run_until_exit(timeout=4)
        except subprocess.TimeoutExpired:
            self.fail(f"the server started with AUTH_HOOK = {hook_path}")
        self.assertNotEqual(status, 0)
        return server.read_log() + server.log_folder_text()

    def test_a_path_that_is_not_a_usable_hook_stops_the_server(self):
        self.stops("relative/hook.py")
        self.stops(os.path.join(self.work, "no-such-hook"))
        plain = os.path.join(self.work, "plain.txt")
        with open(plain, "w") as f:
            f.write("not a program")
        os.chmod(plain, 0o644)
        self.stops(plain)
        self.stops(self.work)                                   # a folder
        os.chmod(self.hook, 0o757)                              # writable by everybody
        self.stops(self.hook)

    def test_the_numbers_are_checked(self):
        for key, value in (("AUTH_HOOK_TIMEOUT_SECONDS", 0), ("AUTH_HOOK_TIMEOUT_SECONDS", 100), ("AUTH_HOOK_MAX_PARALLEL", 0), ("AUTH_HOOK_MAX_PARALLEL", 99)):
            server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "AUTH_HOOK": self.hook, key: value})
            self.addCleanup(server.stop)
            try:
                status = server.run_until_exit(timeout=4)
            except subprocess.TimeoutExpired:
                self.fail(f"the server started with {key} = {value}")
            self.assertNotEqual(status, 0)
            server.stop()

    def test_without_the_option_nothing_changes(self):
        server = self.server(hook=False)
        server.start()
        self.assertEqual(self.attempt(server, "alice", "alicepw")[1], 530)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.attempt(server, server.user, server.password)[1], 230)


if __name__ == "__main__":
    unittest.main()
