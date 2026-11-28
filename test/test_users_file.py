"""USERS_FILE and ./uFTP --split-users: the users in a file of their own (all optional, off by default).

  USERS_FILE = /path/users.cfg   a second file with USER_n, PASSWORD_n, HOME_n ... in the same format as uftpd.cfg. Its users are added to the ones of
                                 uftpd.cfg (each file numbers its own from 0). The same name in two places, or twice in the users file, stops the server.
                                 A users file that anybody can read is said in the log (it holds passwords).
  ./uFTP --split-users [--config PATH] [--users-file PATH] [--apply]
                                 makes the users file from the users of the configuration file. Without --apply the configuration file is not touched:
                                 it prints what to do. With --apply the configuration file is saved as <file>.bak and rewritten with USERS_FILE.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_users_file.py -v
Environment overrides:  UFTP_BIN, UFTP_USERS_FILE_PORT (default 2190)
"""
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_USERS_FILE_PORT", "2190"))
BIN = os.path.abspath(os.environ.get("UFTP_BIN", DEFAULT_BIN))


class UsersFileTests(unittest.TestCase):
    port = PORT

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="uftp-usersfile-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.home = os.path.join(self.dir, "home")
        os.mkdir(self.home)
        os.chmod(self.home, 0o777)

    def users_file(self, text, mode=0o600):
        path = os.path.join(self.dir, "users.cfg")
        with open(path, "w") as f:
            f.write(text.replace("{home}", self.home))
        os.chmod(path, mode)
        return path

    def server(self, **config):
        server = UFTPTestServer(port=self.port, idle_timeout=60, extra_config=dict({"MAXIMUM_LOG_FILES": 1}, **config))
        self.addCleanup(server.stop)
        return server

    def stops(self, **config):
        server = self.server(**config)
        try:
            status = server.run_until_exit(timeout=4)
        except subprocess.TimeoutExpired:
            self.fail(f"the server started with {config}")
        self.assertNotEqual(status, 0)
        text = server.read_log() + server.log_folder_text()
        server.stop()
        return text

    def login(self, server, user, password):
        c = FtpControl(self.port, user, password, login=False)
        self.addCleanup(c.close)
        c.cmd(f"USER {user}")
        return c, c.cmd(f"PASS {password}")[0]

    # ---------------------------------------------------------------------------------
    def test_the_users_of_both_files_can_log_in(self):
        path = self.users_file("USER_0 = fileuser\nPASSWORD_0 = filepw\nHOME_0 = {home}/\n"
                               "USER_1 = viewer\nPASSWORD_1 = viewpw\nHOME_1 = {home}/\nREAD_ONLY_1 = true\n")
        server = self.server(USERS_FILE=path)
        server.start()
        self.assertEqual(self.login(server, server.user, server.password)[1], 230)      # the user of uftpd.cfg
        self.assertEqual(self.login(server, "fileuser", "filepw")[1], 230)
        c, code = self.login(server, "viewer", "viewpw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR new.txt", c.pasv(), b"x"), 550)                  # the options of the users file count too
        self.assertEqual(self.login(server, "fileuser", "wrong")[1], 530)

    def test_the_home_and_the_files_of_a_user_of_the_file_work(self):
        path = self.users_file("USER_0 = fileuser\nPASSWORD_0 = filepw\nHOME_0 = {home}/\n")
        server = self.server(USERS_FILE=path)
        server.start()
        c, code = self.login(server, "fileuser", "filepw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR mine.txt", c.pasv(), b"data"), 226)
        self.assertEqual(open(os.path.join(self.home, "mine.txt"), "rb").read(), b"data")

    def test_the_same_name_in_both_files_stops_the_server(self):
        path = self.users_file("USER_0 = username\nPASSWORD_0 = other\nHOME_0 = {home}/\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("USERS_FILE", text)
        self.assertIn("username", text)

    def test_the_same_name_twice_in_the_users_file_stops_the_server(self):
        path = self.users_file("USER_0 = twin\nPASSWORD_0 = a\nHOME_0 = {home}/\nUSER_1 = twin\nPASSWORD_1 = b\nHOME_1 = {home}/\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("twin", text)

    def test_a_missing_users_file_stops_the_server(self):
        text = self.stops(USERS_FILE=os.path.join(self.dir, "no-such-file.cfg"))
        self.assertIn("USERS_FILE", text)
        self.assertIn("no-such-file.cfg", text)

    def test_a_wrong_hash_in_the_users_file_stops_the_server(self):
        path = self.users_file("USER_0 = hashed\nPASSWORD_0 = $pbkdf2-sha256$100000$bad\nHOME_0 = {home}/\n")
        self.assertIn("PASSWORD_0", self.stops(USERS_FILE=path))

    def test_a_users_file_that_anybody_can_read_is_said_in_the_log(self):
        path = self.users_file("USER_0 = fileuser\nPASSWORD_0 = filepw\nHOME_0 = {home}/\n", mode=0o644)
        server = self.server(USERS_FILE=path)
        server.start()
        deadline = time.monotonic() + 5
        while "readable" not in server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        text = server.log_folder_text()
        self.assertIn("USERS_FILE", text)
        self.assertIn("readable", text)
        self.assertEqual(self.login(server, "fileuser", "filepw")[1], 230)               # it still works

    def test_a_users_file_only_for_its_owner_says_nothing(self):
        path = self.users_file("USER_0 = fileuser\nPASSWORD_0 = filepw\nHOME_0 = {home}/\n", mode=0o600)
        server = self.server(USERS_FILE=path)
        server.start()
        time.sleep(1.5)
        self.assertNotIn("readable", server.log_folder_text())

    def test_without_the_option_nothing_changes(self):
        server = self.server()
        server.start()
        self.assertEqual(self.login(server, server.user, server.password)[1], 230)

    def test_the_configuration_file_can_number_its_users_with_gaps(self):
        server = self.server(USER_2="two", PASSWORD_2="twopw", HOME_2="{home}/",
                             USER_10="ten", PASSWORD_10="tenpw", HOME_10="{home}/")
        server.start()
        for user, password in ((server.user, server.password), ("two", "twopw"), ("ten", "tenpw")):
            self.assertEqual(self.login(server, user, password)[1], 230, user)

    def test_the_users_file_can_number_its_users_with_gaps(self):
        path = self.users_file("USER_0 = zero\nPASSWORD_0 = zeropw\nHOME_0 = {home}/\n"
                               "USER_2 = two\nPASSWORD_2 = twopw\nHOME_2 = {home}/\n"
                               "USER_10 = ten\nPASSWORD_10 = tenpw\nHOME_10 = {home}/\n")
        server = self.server(USERS_FILE=path)
        server.start()
        for user, password in (("zero", "zeropw"), ("two", "twopw"), ("ten", "tenpw")):
            self.assertEqual(self.login(server, user, password)[1], 230, user)

    def test_a_user_without_a_password_stops_the_server(self):
        path = self.users_file("USER_2 = nopassword\nHOME_2 = {home}/\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("USER_2", text)
        self.assertIn("PASSWORD_2", text)

    def test_a_user_without_a_home_stops_the_server(self):
        path = self.users_file("USER_10 = nohome\nPASSWORD_10 = pw\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("USER_10", text)
        self.assertIn("HOME_10", text)

    def test_an_option_of_a_user_that_is_not_defined_stops_the_server(self):
        path = self.users_file("USER_0 = ok\nPASSWORD_0 = pw\nHOME_0 = {home}/\nPERMISSIONS_3 = list,download\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("PERMISSIONS_3", text)
        self.assertIn("USER_3", text)

    def test_an_option_of_a_user_that_is_not_defined_in_the_configuration_stops_the_server(self):
        text = self.stops(UMASK_4="027")
        self.assertIn("UMASK_4", text)
        self.assertIn("USER_4", text)

    def test_the_same_name_in_two_files_with_gaps_stops_the_server(self):
        path = self.users_file("USER_3 = username\nPASSWORD_3 = other\nHOME_3 = {home}/\n")
        text = self.stops(USERS_FILE=path)
        self.assertIn("USERS_FILE", text)
        self.assertIn("username", text)


# ---------------------------------------------------------------------------------------
MAIN_CONFIG = """# my configuration
FTP_PORT = {port}
MAXIMUM_ALLOWED_FTP_CONNECTION = 20
SINGLE_INSTANCE = false
DAEMON_MODE = false
RESPAWN_PROCESS = false
LOG_FOLDER = {dir}/log/
MAXIMUM_LOG_FILES = 1
RANDOM_PORT_START = 41000
RANDOM_PORT_END = 41100

# the users
USER_0 = alice
PASSWORD_0 = alicepw
HOME_0 = {home}/
USER_NAME_OWNER_0 = {owner}
GROUP_NAME_OWNER_0 = {group}
PERMISSIONS_0 = list,download

USER_1 = bob
PASSWORD_1 = bobpw
HOME_1 = {home}/
MAX_CONNECTION_PER_ACCOUNT_1 = 3
MAX_DOWNLOAD_SPEED_1 = 50
MAX_UPLOAD_SPEED_1 = 40

BLOCK_USER_0 = guest
IDLE_MAX_TIMEOUT = 90
"""


class SplitUsersTests(unittest.TestCase):
    port = PORT + 1

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="uftp-split-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        os.mkdir(os.path.join(self.dir, "log"))
        self.home = os.path.join(self.dir, "home")
        os.mkdir(self.home)
        os.chmod(self.home, 0o777)
        import grp
        import pwd
        self.owner = pwd.getpwuid(os.geteuid()).pw_name
        self.group = grp.getgrgid(os.getegid()).gr_name
        self.config = os.path.join(self.dir, "uftpd.cfg")
        certificate = ""
        if shutil.which("openssl"):                       # a build with TLS needs a certificate to start
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                            "-keyout", os.path.join(self.dir, "key.pem"), "-out", os.path.join(self.dir, "cert.pem")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            certificate = f"CERTIFICATE_PATH = {self.dir}/cert.pem\nPRIVATE_CERTIFICATE_PATH = {self.dir}/key.pem\n"
        with open(self.config, "w") as f:
            f.write(certificate + MAIN_CONFIG.format(port=self.port, dir=self.dir, home=self.home, owner=self.owner, group=self.group))
        os.chmod(self.config, 0o640)
        self.users = os.path.join(self.dir, "uftpd-users.cfg")

    def split(self, *args):
        return subprocess.run([BIN, "--split-users", "--config", self.config] + list(args), capture_output=True, text=True, cwd=self.dir, timeout=20)

    def read(self, path):
        with open(path) as f:
            return f.read()

    def test_it_makes_the_users_file_and_leaves_the_configuration_alone(self):
        before = self.read(self.config)
        result = self.split()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read(self.config), before)                                # not touched
        text = self.read(self.users)
        for line in ("USER_0 = alice", "PASSWORD_0 = alicepw", "PERMISSIONS_0 = list,download", "USER_1 = bob", "MAX_CONNECTION_PER_ACCOUNT_1 = 3", "MAX_DOWNLOAD_SPEED_1 = 50", "MAX_UPLOAD_SPEED_1 = 40"):
            self.assertIn(line, text)
        self.assertNotIn("FTP_PORT", text)
        self.assertNotIn("BLOCK_USER_0", text)                                          # a list of names, not a user
        mode = stat.S_IMODE(os.stat(self.users).st_mode)
        self.assertEqual(mode & 0o007, 0, oct(mode))                                    # nobody else can read it
        self.assertEqual(mode & 0o600, 0o600)
        self.assertIn("USERS_FILE", result.stdout)                                      # it says what to do
        self.assertIn(self.users, result.stdout)
        self.assertIn("--apply", result.stdout)
        self.assertIn("PERMISSIONS_0 = list,download\n\nUSER_1 = bob\n", text)          # a blank line between two users

    def test_users_with_gaps_keep_their_numbers(self):
        text = self.read(self.config)
        for old, new in (("USER_1", "USER_10"), ("PASSWORD_1", "PASSWORD_10"), ("HOME_1", "HOME_10"),
                         ("MAX_CONNECTION_PER_ACCOUNT_1", "MAX_CONNECTION_PER_ACCOUNT_10"),
                         ("MAX_DOWNLOAD_SPEED_1", "MAX_DOWNLOAD_SPEED_10"), ("MAX_UPLOAD_SPEED_1", "MAX_UPLOAD_SPEED_10")):
            text = text.replace(old, new)
        with open(self.config, "w") as f:
            f.write(text)
        result = self.split("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        users = self.read(self.users)
        self.assertIn("USER_0 = alice", users)
        self.assertIn("USER_10 = bob", users)
        self.assertIn("PERMISSIONS_0 = list,download\n\nUSER_10 = bob\n", users)
        check = subprocess.run([BIN, "--check", self.config], capture_output=True, text=True, timeout=20)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_it_does_not_overwrite_a_users_file(self):
        with open(self.users, "w") as f:
            f.write("mine\n")
        result = self.split()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exists", result.stderr)
        self.assertEqual(self.read(self.users), "mine\n")

    def test_the_users_file_can_be_chosen(self):
        other = os.path.join(self.dir, "elsewhere.cfg")
        result = self.split("--users-file", other)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("USER_0 = alice", self.read(other))
        self.assertFalse(os.path.exists(self.users))

    def test_apply_saves_the_configuration_and_rewrites_it(self):
        before = self.read(self.config)
        result = self.split("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read(self.config + ".bak"), before)                       # the copy of safety
        after = self.read(self.config)
        self.assertIn(f"USERS_FILE = {self.users}", after)
        for gone in ("USER_0 = alice", "PASSWORD_0", "HOME_0", "USER_NAME_OWNER_0", "PERMISSIONS_0", "USER_1 = bob", "MAX_CONNECTION_PER_ACCOUNT_1", "MAX_DOWNLOAD_SPEED_1", "MAX_UPLOAD_SPEED_1"):
            self.assertNotIn(gone, after)
        for kept in ("# my configuration", "FTP_PORT = ", "BLOCK_USER_0 = guest", "IDLE_MAX_TIMEOUT = 90", "RANDOM_PORT_END = 41100"):
            self.assertIn(kept, after)
        self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o640)             # the mode of the configuration stays

    def test_the_server_starts_with_the_split_configuration_and_the_users_work(self):
        self.assertEqual(self.split("--apply").returncode, 0)
        log = open(os.path.join(self.dir, "server.out"), "wb")
        process = subprocess.Popen([BIN], cwd=self.dir, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.2)
        c = FtpControl(self.port, login=False)
        self.addCleanup(c.close)
        c.cmd("USER alice")
        self.assertEqual(c.cmd("PASS alicepw")[0], 230)
        d = FtpControl(self.port, login=False)
        self.addCleanup(d.close)
        d.cmd("USER bob")
        self.assertEqual(d.cmd("PASS bobpw")[0], 230)
        self.assertEqual(d.upload("STOR bob.txt", d.pasv(), b"bob"), 226)               # bob has no restrictions
        data = c.pasv()
        self.addCleanup(data.close)
        self.assertEqual(c.cmd("STOR alice.txt")[0], 550)                              # alice is read only (PERMISSIONS_0)

    def test_apply_does_not_overwrite_a_backup(self):
        with open(self.config + ".bak", "w") as f:
            f.write("old copy\n")
        before = self.read(self.config)
        result = self.split("--apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.read(self.config), before)
        self.assertFalse(os.path.exists(self.users))                                    # nothing was made
        self.assertEqual(self.read(self.config + ".bak"), "old copy\n")

    def test_a_configuration_without_users_is_an_error(self):
        with open(self.config, "w") as f:
            f.write("FTP_PORT = 2121\n")
        result = self.split()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no users", result.stderr)
        self.assertFalse(os.path.exists(self.users))

    def test_a_number_with_leading_zeros_is_an_error(self):
        text = self.read(self.config)
        for old, new in (("USER_0", "USER_00"), ("PASSWORD_0", "PASSWORD_00"), ("HOME_0", "HOME_00"),
                         ("USER_NAME_OWNER_0", "USER_NAME_OWNER_00"), ("GROUP_NAME_OWNER_0", "GROUP_NAME_OWNER_00"),
                         ("PERMISSIONS_0", "PERMISSIONS_00")):
            text = text.replace(old, new)
        with open(self.config, "w") as f:
            f.write(text)
        result = self.split()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("leading zeros", result.stderr)
        self.assertFalse(os.path.exists(self.users))

    def test_an_unknown_option_is_a_usage_error(self):
        result = self.split("--no-such-option")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr)


if __name__ == "__main__":
    unittest.main()
