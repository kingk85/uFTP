"""SIGHUP and uftpctl reload: the users are read again without a restart.

SIGHUP reads the certificate again and the users: the configuration file and USERS_FILE. A user that was added can log in, one that was removed can
not, a new password and new permissions work. A file that is not valid (a field missing, a duplicate name, a file that is gone) leaves the users of
before: the server says so in the log and goes on.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_users_reload.py -v
Environment overrides: UFTP_BIN, UFTPCTL, UFTP_USERS_RELOAD_PORT (default 2192).
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_USERS_RELOAD_PORT", "2192"))
BIN = os.path.abspath(os.environ.get("UFTP_BIN", DEFAULT_BIN))
CTL = os.path.abspath(os.environ.get("UFTPCTL", os.path.join(os.path.dirname(BIN), "uftpctl")))


class UsersReloadTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="uftp-reload-users-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.home = os.path.join(self.dir, "home")
        for name in ("home", "log"):
            os.mkdir(os.path.join(self.dir, name))
        self.config = os.path.join(self.dir, "uftpd.cfg")
        self.users = os.path.join(self.dir, "users.cfg")
        self.log = os.path.join(self.dir, "server.log")
        self.process = None
        certificate = ""
        if shutil.which("openssl"):
            certificate = ("CERTIFICATE_PATH = %s/cert.pem\nPRIVATE_CERTIFICATE_PATH = %s/key.pem\n" % (self.dir, self.dir))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                            "-keyout", os.path.join(self.dir, "key.pem"), "-out", os.path.join(self.dir, "cert.pem")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.write_config(certificate)

    def write_config(self, certificate=""):
        with open(self.config, "w") as f:
            f.write("FTP_PORT = %d\nMAXIMUM_LOG_FILES = 1\nLOG_FOLDER = %s/log/\nDAEMON_MODE = false\nRESPAWN_PROCESS = false\n"
                    "SINGLE_INSTANCE = false\nMAX_CONNECTION_TRY_PER_IP = 0\nUSERS_FILE = %s\nUSER_0 = mainuser\nPASSWORD_0 = mainpw\nHOME_0 = %s/\n%s"
                    % (PORT, self.dir, self.users, self.home, certificate))
        os.chmod(self.config, 0o600)

    def write_users(self, text):
        with open(self.users, "w") as f:
            f.write(text.replace("{home}", self.home + "/"))
        os.chmod(self.users, 0o600)

    def start(self):
        out = open(self.log, "wb")
        self.addCleanup(out.close)
        self.process = subprocess.Popen([BIN], cwd=self.dir, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
                return
            except OSError:
                time.sleep(0.1)
        self.fail("the server did not start:\n" + self.log_text())

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None

    def log_text(self):
        text = ""
        folder = os.path.join(self.dir, "log")
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                path = os.path.join(folder, name)
                if not os.path.islink(path):
                    with open(path, errors="replace") as f:
                        text += f.read()
        return text

    def messages(self):
        """The log and the errors on standard error (the reason of a file that is not valid)."""
        try:
            with open(self.log, errors="replace") as f:
                return self.log_text() + f.read()
        except OSError:
            return self.log_text()

    def reload(self, expect):
        before = self.log_text().count(expect)
        os.kill(self.process.pid, 1)                                              # SIGHUP
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and self.log_text().count(expect) == before:
            time.sleep(0.05)
        self.assertGreater(self.log_text().count(expect), before, self.log_text()[-2000:])

    def hash(self, password):
        result = subprocess.run([BIN, "--hash-password"], input=password + "\n", capture_output=True, text=True, timeout=20)
        if result.returncode != 0:
            self.skipTest("no hashed passwords in this build")
        return result.stdout.strip()

    def login(self, user, password):
        c = FtpControl(PORT, user, password, login=False, timeout=10)
        self.addCleanup(c.close)
        return c

    def enter(self, user, password):
        c = self.login(user, password)
        c.cmd("USER " + user)
        return c.cmd("PASS " + password)[0]

    # ---------------------------------------------------------------------------------
    def test_a_user_that_is_added_can_log_in_and_one_that_is_removed_can_not(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = alicepw\nHOME_0 = {home}\n")
        self.start()
        self.assertEqual(self.enter("alice", "alicepw"), 230)
        self.write_users("USER_0 = bob\nPASSWORD_0 = bobpw\nHOME_0 = {home}\n")
        self.reload("users read again")
        self.assertEqual(self.enter("bob", "bobpw"), 230)
        self.assertEqual(self.enter("alice", "alicepw"), 530)

    def test_a_new_password_works_after_the_reload(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = oldpw\nHOME_0 = {home}\n")
        self.start()
        self.assertEqual(self.enter("alice", "oldpw"), 230)
        self.write_users("USER_0 = alice\nPASSWORD_0 = newpw\nHOME_0 = {home}\n")
        self.reload("users read again")
        self.assertEqual(self.enter("alice", "newpw"), 230)
        self.assertEqual(self.enter("alice", "oldpw"), 530)

    def test_a_hashed_password_can_change(self):
        first, second = self.hash("oldpw"), None
        self.write_users("USER_0 = alice\nPASSWORD_0 = %s\nHOME_0 = {home}\n" % first)
        self.start()
        self.assertEqual(self.enter("alice", "oldpw"), 230)
        second = self.hash("newpw")
        self.write_users("USER_0 = alice\nPASSWORD_0 = %s\nHOME_0 = {home}\n" % second)
        self.reload("users read again")
        self.assertEqual(self.enter("alice", "newpw"), 230)
        self.assertEqual(self.enter("alice", "oldpw"), 530)

    def test_the_permissions_of_a_new_login_follow_the_reload(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        before = FtpControl(PORT, "alice", "pw", timeout=10)
        self.addCleanup(before.close)
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\nREAD_ONLY_0 = true\n")
        self.reload("users read again")
        after = FtpControl(PORT, "alice", "pw", timeout=10)
        self.addCleanup(after.close)
        self.assertEqual(after.upload("STOR after.txt", after.pasv(), b"x"), 550)  # the new login is read-only
        self.assertEqual(before.upload("STOR before.txt", before.pasv(), b"x"), 226)   # the open one keeps its settings

    def test_a_user_added_to_the_configuration_file(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        with open(self.config, "a") as f:
            f.write("USER_7 = mainadded\nPASSWORD_7 = mainpw\nHOME_7 = %s/\n" % self.home)
        self.reload("users read again")
        self.assertEqual(self.enter("mainadded", "mainpw"), 230)

    def test_a_file_that_is_not_valid_leaves_the_users_of_before(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = nobob\nPASSWORD_0 = pw\n")                     # HOME_0 is missing
        self.reload("the users are not reloaded")
        self.assertEqual(self.enter("alice", "pw"), 230)
        self.assertEqual(self.enter("nobob", "pw"), 530)

    def test_a_duplicate_name_stops_the_reload(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = mainuser\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.reload("the users are not reloaded")
        self.assertIn("defined twice", self.messages())
        self.assertEqual(self.enter("alice", "pw"), 230)

    def test_a_users_file_that_is_gone_leaves_the_users_of_before(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        os.unlink(self.users)
        self.reload("the users are not reloaded")
        self.assertEqual(self.enter("alice", "pw"), 230)

    def test_a_second_reload_works(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = apw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = bob\nPASSWORD_0 = bpw\nHOME_0 = {home}\n")
        self.reload("users read again")
        self.write_users("USER_0 = carol\nPASSWORD_0 = cpw\nHOME_0 = {home}\n")
        os.kill(self.process.pid, 1)                                              # a second reload; its log line can be one of the repeated ones
        deadline = time.monotonic() + 20
        code = 0
        while time.monotonic() < deadline:
            c = self.login("carol", "cpw")
            c.cmd("USER carol")
            code = c.cmd("PASS cpw")[0]
            c.close()
            if code == 230:
                break
            time.sleep(0.2)
        self.assertEqual(code, 230)
        self.assertEqual(self.enter("bob", "bpw"), 530)
        self.assertEqual(self.enter("alice", "apw"), 530)

    def test_an_option_without_its_user_stops_the_reload(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\nPERMISSIONS_3 = list,download\n")
        self.reload("the users are not reloaded")
        self.assertEqual(self.enter("alice", "pw"), 230)

    def test_the_networks_change_for_new_logins(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\nALLOW_FROM_0 = 192.0.2.1\n")
        self.reload("users read again")
        self.assertEqual(self.enter("alice", "pw"), 530)

    def test_the_home_changes_for_new_logins(self):
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        second = os.path.join(self.dir, "second")
        os.mkdir(second)
        with open(os.path.join(second, "marker"), "w") as f:
            f.write("in the new home")
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = %s/\n" % second)
        self.reload("users read again")
        c = FtpControl(PORT, "alice", "pw", timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("SIZE marker")[0], 213)

    @unittest.skipUnless(os.path.isfile(CTL), "uftpctl is not built")
    def test_uftpctl_reload_does_the_same(self):
        self.write_config("CONTROL_SOCKET = %s/control.sock\n" % self.dir)
        self.write_users("USER_0 = alice\nPASSWORD_0 = pw\nHOME_0 = {home}\n")
        self.start()
        self.write_users("USER_0 = carol\nPASSWORD_0 = cpw\nHOME_0 = {home}\n")
        answer = subprocess.run([CTL, "--config", self.config, "reload"], capture_output=True, text=True, timeout=20)
        self.assertEqual(answer.returncode, 0, answer.stdout + answer.stderr)
        self.assertIn("users read again", answer.stdout)
        self.assertEqual(self.enter("carol", "cpw"), 230)


if __name__ == "__main__":
    unittest.main()
