"""uftpctl adduser and passwd: the users of the configuration file.

  ./uftpctl [--config FILE] [--file PATH] adduser
  ./uftpctl [--config FILE] [--file PATH] passwd [NAME]

adduser asks for the name, the password, the home and the options, and writes USER_n, PASSWORD_n, HOME_n (and the options that
are given) to USERS_FILE when the configuration has one, or to the configuration file itself. passwd changes only PASSWORD_n.
The password is asked on the terminal, never on the command line, and saved as a PBKDF2-SHA256 hash (a build with OpenSSL).
The file keeps its mode and owner, and the text of before is saved as .bak.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_uftpctl_users.py -v
Environment overrides: UFTP_BIN.
"""
import base64
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import DEFAULT_BIN  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SOURCE = os.path.join(ROOT, "tools", "uftpctl.c")
BIN = os.path.abspath(os.environ.get("UFTP_BIN", DEFAULT_BIN))
DEFAULTS = ("",) * 9                    # owner user, read-only, permissions, allow, deny, max connections, download, upload, umask


def key_value(text, name):
    match = re.search(r"(?m)^%s = (.*)$" % re.escape(name), text)
    return match.group(1) if match else None


class UftpctlUsersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftpctl-users-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        cls.ctl = os.path.join(cls.work, "uftpctl")
        cls.ctl_no_ssl = os.path.join(cls.work, "uftpctl-no-ssl")
        try:
            subprocess.run(["cc", "-Wall", "-O2", "-D", "OPENSSL_ENABLED", SOURCE, "-o", cls.ctl, "-lssl", "-lcrypto"],
                           check=True, capture_output=True)
            subprocess.run(["cc", "-Wall", "-O2", SOURCE, "-o", cls.ctl_no_ssl], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise unittest.SkipTest("cc or OpenSSL is missing: %s" % e)

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=self.work)
        self.home = os.path.join(self.dir, "home")
        os.mkdir(self.home)
        self.users = os.path.join(self.dir, "users.cfg")
        self.main = os.path.join(self.dir, "uftpd.cfg")
        with open(self.users, "w") as f:
            f.write("USER_0 = olduser\nPASSWORD_0 = oldpw\nHOME_0 = %s/\n" % self.home)
        os.chmod(self.users, 0o600)
        with open(self.main, "w") as f:
            f.write("FTP_PORT = 3999\nMAXIMUM_LOG_FILES = 0\nUSERS_FILE = %s\n"
                    "USER_1 = mainuser\nPASSWORD_1 = mainpw\nHOME_1 = %s/\n" % (self.users, self.home))
        os.chmod(self.main, 0o640)

    def add(self, *answers, program=None, extra=(), config=None):
        return subprocess.run([program or self.ctl, "--config", config or self.main, "adduser"] + list(extra),
                              input="".join(answer + "\n" for answer in answers), capture_output=True, text=True, timeout=20)

    def passwd(self, name=None, password="newpw", program=None, extra=()):
        command = [program or self.ctl, "--config", self.main, "passwd"] + ([name] if name is not None else []) + list(extra)
        return subprocess.run(command, input=password + "\n", capture_output=True, text=True, timeout=20)

    def read(self, path):
        with open(path) as f:
            return f.read()

    def assert_hash(self, text, number, password):
        stored = key_value(text, "PASSWORD_%d" % number)
        self.assertIsNotNone(stored)
        self.assertRegex(stored, r"^\$pbkdf2-sha256\$\d+\$")
        parts = stored.split("$")
        iterations, salt, digest = parts[2], parts[3], parts[4]
        salt = base64.b64decode(salt.replace(".", "+") + "==")
        expected = base64.b64encode(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iterations)))
        self.assertEqual(expected.decode().rstrip("=").replace("+", "."), digest)

    # ---------------------------------------------------------------------------------
    def test_adduser_writes_a_hashed_user_to_the_users_file(self):
        before_main, before_users = self.read(self.main), self.read(self.users)
        result = self.add("newuser", "secret", self.home + "/", *DEFAULTS)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        users = self.read(self.users)
        self.assertIn("USER_1 = newuser\n", users)
        self.assertIn("HOME_1 = %s/\n" % self.home, users)
        self.assertIn("$pbkdf2-sha256$600000$", users)
        self.assertNotIn("secret", users)
        self.assert_hash(users, 1, "secret")
        self.assertEqual(self.read(self.main), before_main)                     # USERS_FILE is used
        self.assertEqual(self.read(self.users + ".bak"), before_users)          # the copy of before
        self.assertEqual(stat.S_IMODE(os.stat(self.users).st_mode), 0o600)      # the mode stays
        self.assertIn("USER_1", result.stdout)

    def test_the_options_that_are_given_are_written(self):
        result = self.add("newuser", "secret", self.home + "/",
                          "ftpuser", "ftpgroup", "true",
                          "192.0.2.0/24", "192.0.2.9", "5", "100", "50", "027")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        users = self.read(self.users)
        for line in ("USER_NAME_OWNER_1 = ftpuser", "GROUP_NAME_OWNER_1 = ftpgroup", "READ_ONLY_1 = true",
                     "ALLOW_FROM_1 = 192.0.2.0/24", "DENY_FROM_1 = 192.0.2.9", "MAX_CONNECTION_PER_ACCOUNT_1 = 5",
                     "MAX_DOWNLOAD_SPEED_1 = 100", "MAX_UPLOAD_SPEED_1 = 50", "UMASK_1 = 027"):
            self.assertIn(line, users)
        self.assertNotIn("PERMISSIONS_1", users)                                # read-only: all set both would stop the server

    def test_permissions_can_be_given(self):
        result = self.add("newuser", "secret", self.home + "/", "", "", "list,download",
                          "", "", "", "", "", "")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PERMISSIONS_1 = list,download\n", self.read(self.users))

    def test_a_name_that_is_already_there_is_refused(self):
        for name in ("olduser", "mainuser"):
            with self.subTest(name=name):
                before = self.read(self.users)
                result = self.add(name, "secret", self.home + "/", *DEFAULTS)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(name, result.stdout + result.stderr)
                self.assertEqual(self.read(self.users), before)

    def test_file_chooses_another_file(self):
        other = os.path.join(self.dir, "other.cfg")
        with open(other, "w") as f:
            f.write("# no users\n")
        os.chmod(other, 0o600)
        result = self.add("solo", "secret", self.home + "/", *DEFAULTS, extra=("--file", other))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("USER_0 = solo\n", self.read(other))
        self.assertNotIn("solo", self.read(self.users))

    def test_an_invalid_value_changes_nothing(self):
        before = self.read(self.users)
        result = self.add("newuser", "secret", self.home + "/", "", "", "list,something-else", "", "", "", "", "", "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("permissions", result.stderr)
        self.assertEqual(self.read(self.users), before)
        self.assertFalse(os.path.exists(self.users + ".bak"))

    def test_the_iterations_can_be_chosen(self):
        result = self.add("newuser", "secret", self.home + "/", *DEFAULTS, extra=("--iterations", "1000"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        users = self.read(self.users)
        self.assertIn("$pbkdf2-sha256$1000$", users)
        self.assert_hash(users, 1, "secret")
        result = self.passwd("olduser", password="newpw", extra=("--iterations", "2000"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("$pbkdf2-sha256$2000$", self.read(self.users))
        self.assert_hash(self.read(self.users), 0, "newpw")

    def test_a_number_of_iterations_that_is_not_valid_changes_nothing(self):
        before = self.read(self.users)
        for value in ("0", "-1", "10000001", "abc"):
            with self.subTest(value=value):
                result = self.add("newuser", "secret", self.home + "/", *DEFAULTS, extra=("--iterations", value))
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("iterations", result.stderr)
        self.assertEqual(self.read(self.users), before)

    def test_passwd_changes_only_the_password(self):
        before = self.read(self.users)
        result = self.passwd("olduser")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        after = self.read(self.users)
        self.assertEqual(len(before.splitlines()), len(after.splitlines()))
        for line in before.splitlines():
            if not line.startswith("PASSWORD_0 = "):
                self.assertIn(line, after)
        self.assertNotEqual(key_value(before, "PASSWORD_0"), key_value(after, "PASSWORD_0"))
        self.assert_hash(after, 0, "newpw")
        self.assertNotIn("newpw", after)
        self.assertEqual(self.read(self.users + ".bak"), before)

    def test_passwd_of_a_user_of_the_main_file(self):
        result = self.passwd("mainuser", password="other")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_hash(self.read(self.main), 1, "other")

    def test_passwd_of_a_user_that_is_not_there(self):
        result = self.passwd("nobody")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nobody", result.stderr)

    def test_a_file_that_can_not_be_written_is_refused(self):
        if os.geteuid() == 0:
            self.skipTest("root can write a file with mode 400")
        os.chmod(self.users, 0o400)
        self.addCleanup(os.chmod, self.users, 0o600)
        before = self.read(self.users)
        result = self.add("newuser", "secret", self.home + "/", *DEFAULTS)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("can not be written", result.stderr)
        self.assertEqual(self.read(self.users), before)

    def test_without_openssl_the_hash_can_not_be_made(self):
        before = self.read(self.users)
        result = self.add("newuser", "secret", self.home + "/", *DEFAULTS, program=self.ctl_no_ssl)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("OpenSSL", result.stderr)
        self.assertEqual(self.read(self.users), before)
        self.assertFalse(os.path.exists(self.users + ".bak"))

    def test_the_password_is_asked_twice_and_not_shown(self):
        import pty

        master, slave = pty.openpty()
        process = subprocess.Popen([self.ctl, "--config", self.main, "adduser"], stdin=slave, stdout=slave, stderr=slave,
                                   close_fds=True)
        os.close(slave)
        self.addCleanup(os.close, master)
        self.addCleanup(process.kill)
        for answer in ("newuser", "Secret-Password", "Secret-Password", self.home + "/") + DEFAULTS:
            os.write(master, (answer + "\n").encode())
            time.sleep(0.15)
        output = b""
        while True:
            try:
                part = os.read(master, 4096)
            except OSError:
                break
            if not part:
                break
            output += part
        process.wait(timeout=10)
        self.assertEqual(process.returncode, 0, output)
        self.assertNotIn(b"Secret-Password", output)
        self.assertIn(b"Repeat the password", output)
        self.assert_hash(self.read(self.users), 1, "Secret-Password")

    def test_the_owner_needs_its_group(self):
        before = self.read(self.users)
        result = self.add("newuser", "secret", self.home + "/", "ftpuser", "", *DEFAULTS)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("together", result.stderr)
        self.assertEqual(self.read(self.users), before)

    def test_a_home_with_spaces_is_quoted(self):
        spaced = os.path.join(self.dir, "home with spaces")
        os.mkdir(spaced)
        result = self.add("newuser", "secret", spaced + "/", *DEFAULTS)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('HOME_1 = "%s/"\n' % spaced, self.read(self.users))

    def test_a_file_that_does_not_exist_is_refused(self):
        result = self.add("newuser", "secret", self.home + "/", *DEFAULTS,
                          extra=("--file", os.path.join(self.dir, "missing.cfg")))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not exist", result.stderr)

    def test_passwd_with_file(self):
        result = self.passwd("olduser", extra=("--file", self.users))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_hash(self.read(self.users), 0, "newpw")

    def test_a_user_defined_twice_is_refused(self):
        with open(self.main, "a") as f:
            f.write("USER_2 = olduser\nPASSWORD_2 = other\nHOME_2 = %s/\n" % self.home)
        before = self.read(self.users)
        result = self.passwd("olduser")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("defined twice", result.stderr)
        self.assertEqual(self.read(self.users), before)

    def test_a_second_copy_has_its_own_name(self):
        self.assertEqual(self.add("one", "pw", self.home + "/", *DEFAULTS).returncode, 0)
        self.assertEqual(self.add("two", "pw", self.home + "/", *DEFAULTS).returncode, 0)
        self.assertEqual(self.read(self.users + ".bak.1").count("USER_1 = one"), 1)
        self.assertIn("USER_2 = two", self.read(self.users))

    def test_a_limit_or_an_umask_that_is_not_valid_changes_nothing(self):
        before = self.read(self.users)
        for answers, word in ((
                ("", "", "", "", "", "-1", "", "", ""), "limit"),
                (("", "", "", "", "", "", "", "", "999"), "umask")):
            with self.subTest(word=word):
                result = self.add("newuser", "secret", self.home + "/", *answers)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(word, result.stderr)
        self.assertEqual(self.read(self.users), before)

    def test_iterations_are_refused_for_a_command_of_the_socket(self):
        result = subprocess.run([self.ctl, "--config", self.main, "--iterations", "1000", "status"],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage", result.stderr)

    def test_uFTP_check_accepts_the_new_user(self):
        probe = subprocess.run([BIN, "--hash-password"], input="probe\n", capture_output=True, text=True, timeout=20)
        if probe.returncode != 0:
            self.skipTest("no OpenSSL in this build")
        if shutil.which("openssl") is None:
            self.skipTest("openssl is needed to make the certificate")
        certificate, key = os.path.join(self.dir, "cert.pem"), os.path.join(self.dir, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-keyout", key, "-out", certificate], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(self.main, "a") as f:
            f.write("CERTIFICATE_PATH = %s\nPRIVATE_CERTIFICATE_PATH = %s\n" % (certificate, key))
        self.assertEqual(self.add("newuser", "secret", self.home + "/", *DEFAULTS).returncode, 0)
        self.assertEqual(self.passwd("olduser").returncode, 0)
        check = subprocess.run([BIN, "--check", self.main], capture_output=True, text=True, timeout=20)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertIn("user newuser", check.stdout)


if __name__ == "__main__":
    unittest.main()
