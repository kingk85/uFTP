"""Regression tests for the problems found in a review of the code.

Each test asserts the SAFE behaviour. The tests are marked ``expectedFailure``
while the finding is open: the suite stays green, but if someone fixes the bug
the test becomes an "unexpected success" and unittest fails, which is the signal
to remove the decorator. The ones that are not decorated are controls: they show
that the scenario is otherwise valid.

Covered findings (deterministic, no root needed):
  * HASH/X do not apply the virtual file permissions (a file RETR refuses) (fixed);
  * MFMT changes the date of a file the virtual user can not write (fixed);
  * DELE/RMD ignore the write permission of the parent directory (fixed);
  * RNFR survives USER/PASS and RNTO moves a file to another account's home (fixed);
  * REST is reset by a second transfer command that is refused (fixed);
  * an AUTH_HOOK answer ``readonly=tru`` is accepted instead of refused (fixed);
  * a configuration line without the final newline loses the parameter (fixed);
  * --split-users leaves the backup with the passwords and the original mode,
    and its .new file follows a symlink (fixed);
  * a log file symlink is followed (fixed);
  * a malformed TLS record is accepted with 226 (fixed; a plain EOF without close_notify
    is accepted on purpose: it is not the finding).

Deliberate/documented behaviours are not tested as bugs here: SIZE/MDTM follow the
account permission (not a per-file check), SITE CHMOD uses the write permission (the
documented model), SITE RUN output is 0644 on purpose, and a plain
TLS EOF is accepted for compatibility.

Not covered here (need a stress/TSan harness, not a deterministic test):
  accept starvation (USER/PASS during a transfer: fixed, test_user_switch.py),
  concurrent SSL_shutdown, PASV port race.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_review_findings.py -v
Environment overrides: UFTP_BIN, UFTP_FINDINGS_PORT (default 2240).
"""

import grp
import hashlib
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl, empty_directory, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_FINDINGS_PORT", "2240"))
PASSWORD = "pw"


def other_owner():
    """(user, group) of an account that is not the one running the tests."""
    for user in ("nobody", "daemon"):
        try:
            entry = pwd.getpwnam(user)
        except KeyError:
            continue
        if entry.pw_uid == os.geteuid():
            continue
        try:
            group = grp.getgrgid(entry.pw_gid).gr_name
        except KeyError:
            continue
        return user, group
    return None


def make_file(server, name, mode, content=b"content"):
    path = os.path.join(server.home, name)
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, mode)
    return path


def make_dir(server, name, mode):
    path = os.path.join(server.home, name)
    os.makedirs(path, exist_ok=True)
    os.chmod(path, mode)
    return path


class FindingCase(unittest.TestCase):
    """One server for the class, the home emptied before each test."""

    server_port = PORT
    users = None
    extra_config = {}

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=cls.server_port, idle_timeout=60,
                                    users=cls.users, extra_config=cls.extra_config)
        try:
            cls.server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        self.restore_modes(self.server.home)
        empty_directory(self.server.home)

    @staticmethod
    def restore_modes(directory):
        for root, dirs, _ in os.walk(directory):
            for name in dirs:
                path = os.path.join(root, name)
                if not os.path.islink(path):
                    os.chmod(path, 0o755)

    def connect(self, user=None, password=None):
        c = FtpControl(self.server_port, user or self.server.user,
                       password or self.server.password, timeout=10)
        self.addCleanup(c.close)
        return c

    def refused_transfer(self, c, command):
        data = c.pasv()
        self.addCleanup(data.close)
        return c.cmd(command)


# ---------------------------------------------------------------------------
# Virtual owner: the files belong to the test account, but uFTP checks the
# other bit because the configured owner is somebody else.
# ---------------------------------------------------------------------------
@unittest.skipIf(other_owner() is None, "no other account (nobody) to configure as owner")
class VirtualOwnerFindingTests(FindingCase):
    server_port = PORT
    owner = other_owner()
    extra_config = {"USER_NAME_OWNER_0": owner[0] if owner else "nobody",
                    "GROUP_NAME_OWNER_0": owner[1] if owner else "nogroup"}

    def test_hash_does_not_read_a_file_the_user_cannot_download(self):
        """finding: checksumCommand does not call checkUserFilePermissions."""
        make_file(self.server, "private.bin", 0o600, b"secret")
        c = self.connect()
        self.assertEqual(self.refused_transfer(c, "RETR private.bin")[0], 550)
        code, text = c.cmd("HASH private.bin")
        self.assertEqual(code, 550, text)

    def test_mfmt_does_not_change_a_file_the_user_cannot_write(self):
        """finding: parseCommandMfmt does not call checkUserFilePermissions."""
        path = make_file(self.server, "readonly.bin", 0o644, b"secret")
        before = os.stat(path).st_mtime
        c = self.connect()
        code, text = c.cmd("MFMT 20240101000000 readonly.bin")
        self.assertEqual(code, 550, text)
        self.assertEqual(os.stat(path).st_mtime, before)

    def test_dele_checks_the_parent_directory(self):
        """finding: DELE checks the file, not the directory that contains it."""
        make_dir(self.server, "locked", 0o755)                 # the process user owns it and can unlink
        path = make_file(self.server, "locked/file.bin", 0o666)  # the virtual user has W on the file
        c = self.connect()
        code, text = c.cmd("DELE locked/file.bin")
        self.assertEqual(code, 550, text)
        self.assertTrue(os.path.exists(path))

    def test_dele_in_a_writable_directory_is_a_control(self):
        make_dir(self.server, "open", 0o777)
        make_file(self.server, "open/file.bin", 0o666)
        c = self.connect()
        self.assertEqual(c.cmd("DELE open/file.bin")[0], 250)
        self.assertFalse(os.path.exists(os.path.join(self.server.home, "open", "file.bin")))

    def test_rmd_checks_the_parent_directory(self):
        """finding: RMD checks the directory itself, not its parent."""
        make_dir(self.server, "locked", 0o755)
        make_dir(self.server, "locked/sub", 0o777)
        c = self.connect()
        code, text = c.cmd("RMD locked/sub")
        self.assertEqual(code, 550, text)
        self.assertTrue(os.path.isdir(os.path.join(self.server.home, "locked", "sub")))


# ---------------------------------------------------------------------------
# RNFR does not survive USER: RNTO can not move a file into another home.
# ---------------------------------------------------------------------------
class RnfrFindingTests(FindingCase):
    server_port = PORT + 2
    users = [("alice", PASSWORD), ("bob", PASSWORD)]
    extra_config = {"HOME_0": "{home}/alice/", "HOME_1": "{home}/bob/"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        os.makedirs(os.path.join(cls.server.home, "alice"), exist_ok=True)
        os.makedirs(os.path.join(cls.server.home, "bob"), exist_ok=True)

    def setUp(self):
        for name in ("alice", "bob"):
            directory = os.path.join(self.server.home, name)
            os.makedirs(directory, exist_ok=True)
            empty_directory(directory)

    def test_rnto_does_not_use_a_rnfr_of_the_previous_user(self):
        """fixed: USER clears renameFromFile/renameFromFileWd."""
        alice_home = os.path.join(self.server.home, "alice")
        bob_home = os.path.join(self.server.home, "bob")
        with open(os.path.join(alice_home, "secret.txt"), "wb") as f:
            f.write(b"alice data")
        os.chmod(os.path.join(alice_home, "secret.txt"), 0o666)

        c = FtpControl(self.server_port, "alice", PASSWORD, timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("RNFR /secret.txt")[0], 350)
        self.assertEqual(c.cmd("USER bob")[0], 331)
        self.assertEqual(c.cmd(f"PASS {PASSWORD}")[0], 230)
        code, text = c.cmd("RNTO /stolen.txt")
        self.assertNotEqual(code, 250, text)
        self.assertFalse(os.path.exists(os.path.join(bob_home, "stolen.txt")))


# ---------------------------------------------------------------------------
# REST is taken before the "data worker busy" check.
# ---------------------------------------------------------------------------
class RestFindingTests(FindingCase):
    server_port = PORT + 3

    def test_rest_is_not_reset_by_a_refused_second_transfer(self):
        """finding: takeRestartOffset() runs before replyIfDataChannelNotUsable()."""
        make_file(self.server, "data.bin", 0o666, b"0123456789")
        c = self.connect()
        code, text = c.cmd("PASV")
        self.assertEqual(code, 227, text)
        numbers = [int(n) for n in re.search(r"\(([\d,]+)\)", text).group(1).split(",")]
        data_port = numbers[4] * 256 + numbers[5]
        self.assertEqual(c.cmd("REST 5")[0], 350)

        c.send("RETR data.bin")
        self.assertEqual(c.read_reply()[0], 150)
        c.send("RETR data.bin")
        self.assertEqual(c.read_reply()[0], 425)

        data = socket.create_connection((HOST, data_port), timeout=5)
        self.addCleanup(data.close)
        payload = b""
        while True:
            chunk = data.recv(65536)
            if not chunk:
                break
            payload += chunk
        data.close()
        final = None
        for _ in range(4):
            code, text = c.read_reply()
            if code == 226:
                final = code
                break
        self.assertEqual(final, 226, text)
        self.assertEqual(payload, b"56789")


# ---------------------------------------------------------------------------
# AUTH_HOOK: readonly=tru must refuse the login, not grant everything.
# ---------------------------------------------------------------------------
@unittest.skipIf(os.name != "posix", "needs /bin/sh for the hook")
class ReadOnlyHookFindingTests(unittest.TestCase):
    server_port = PORT + 4

    def test_invalid_readonly_value_is_refused(self):
        """finding: hookParseAttributes treats any value but 1/true as false."""
        work = tempfile.mkdtemp(prefix="uftp-finding-hook-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        os.chmod(work, 0o755)
        home = os.path.join(work, "home")
        os.mkdir(home)
        hook = os.path.join(work, "hook.sh")
        with open(hook, "w") as f:
            f.write("#!/bin/sh\ncat >/dev/null\nprintf 'home=%s\\n' '" + home + "'\nprintf 'readonly=tru\\n'\n")
        os.chmod(hook, 0o755)

        server = UFTPTestServer(port=self.server_port, idle_timeout=60,
                                extra_config={"AUTH_HOOK": hook, "MAXIMUM_LOG_FILES": 0})
        self.addCleanup(server.stop)
        server.start()

        c = FtpControl(self.server_port, login=False, timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("USER hookuser")[0], 331)
        code, text = c.cmd(f"PASS {PASSWORD}")
        if code == 230:
            self.fail("the login was accepted with readonly=tru: %s" % text)
        self.assertEqual(code, 530, text)

# ---------------------------------------------------------------------------
# A configuration line without the final newline.
# ---------------------------------------------------------------------------
class NoFinalNewlineServer(UFTPTestServer):
    def _config_text(self):
        return super()._config_text().rstrip("\n")


class ConfigLastLineFindingTests(unittest.TestCase):
    server_port = PORT + 5

    def test_last_line_without_newline_is_not_silently_lost(self):
        """finding: the parser loses a quoted final value (READ_ONLY_0 = "true")."""
        server = NoFinalNewlineServer(port=self.server_port, idle_timeout=60,
                                      extra_config={"READ_ONLY_0": '"true"'})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(self.server_port, server.user, server.password, timeout=10)
        self.addCleanup(c.close)
        code, text = c.cmd("MKD probe")
        self.assertEqual(code, 550, text)

# ---------------------------------------------------------------------------
# --split-users: backup mode and .new symlink.
# ---------------------------------------------------------------------------
class SplitUsersFindingTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-finding-split-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.config = os.path.join(self.work, "uftpd.cfg")
        with open(self.config, "w") as f:
            f.write("USER_0 = u\nPASSWORD_0 = secret\nHOME_0 = /tmp\n")
        os.chmod(self.config, 0o644)

    def run_split(self):
        result = subprocess.run([DEFAULT_BIN, "--split-users", "--config", self.config, "--apply"],
                                cwd=self.work, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_backup_does_not_keep_the_original_mode(self):
        """finding: the .bak file is fchmod'ed to the mode of the configuration (0644)."""
        self.run_split()
        mode = stat.S_IMODE(os.stat(self.config + ".bak").st_mode)
        self.assertEqual(mode & 0o007, 0, "world-readable backup: %04o" % mode)
        self.assertEqual(mode & 0o020, 0, "group-writable backup: %04o" % mode)

    def test_new_file_does_not_follow_a_symlink(self):
        """finding: .new is opened with O_TRUNC and no O_NOFOLLOW."""
        target = os.path.join(self.work, "target.txt")
        with open(target, "w") as f:
            f.write("ORIGINAL")
        os.symlink(target, self.config + ".new")
        self.run_split()
        with open(target) as f:
            self.assertEqual(f.read(), "ORIGINAL")


# ---------------------------------------------------------------------------
# Log file symlink.
# ---------------------------------------------------------------------------
class LogSymlinkFindingTests(unittest.TestCase):
    server_port = PORT + 6

    def test_a_log_file_symlink_is_not_followed(self):
        """finding: log files are opened without O_NOFOLLOW and fchmod'ed."""
        server = UFTPTestServer(port=self.server_port, idle_timeout=60,
                                extra_config={"MAXIMUM_LOG_FILES": 1})
        self.addCleanup(server.stop)
        server.start()

        target = os.path.join(server.workdir, "target.txt")
        with open(target, "w") as f:
            f.write("ORIGINAL")
        os.chmod(target, 0o600)
        daily = os.path.join(server.workdir, "log", "uftpLog_" + time.strftime("%Y-%m-%d"))
        os.symlink(target, daily + ".new")
        os.replace(daily + ".new", daily)       # at once: the server may be about to make the file

        c = FtpControl(self.server_port, server.user, server.password, timeout=10)
        self.addCleanup(c.close)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and os.path.getsize(target) == len("ORIGINAL"):
            time.sleep(0.05)
        with open(target) as f:
            self.assertEqual(f.read(), "ORIGINAL")


# ---------------------------------------------------------------------------
# Upload TLS with a malformed record. A plain EOF without close_notify is
# accepted on purpose (many clients do that), so it is not the finding tested.
# ---------------------------------------------------------------------------
class TlsUploadFindingTests(FindingCase):
    server_port = PORT + 7

    def test_upload_with_a_malformed_tls_record_is_not_226(self):
        """finding: SSL_ERROR_SSL/WANT with errno 0 is treated as a clean EOF."""
        c = self.connect()
        try:
            c.start_tls()
        except AssertionError as e:
            self.skipTest("no TLS in this build: %s" % e)
        c.login()                     # AUTH TLS resets the session: the login is done again
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT P")[0], 200)

        raw = c.pasv()
        data = c.data_tls(raw=raw)
        self.addCleanup(data.close)
        code, text = c.cmd("STOR partial.bin")
        self.assertEqual(code, 150, text)
        # A TLS record that can not be decrypted, written on a duplicate of the
        # socket so Python's SSL object can not repair it: OpenSSL returns
        # SSL_ERROR_SSL, not a clean EOF.
        fd = os.dup(data.fileno())
        try:
            os.write(fd, b"\x17\x03\x03\x00\x05AAAAA")
        finally:
            os.close(fd)
        data.close()
        code, text = c.read_reply()
        self.assertNotEqual(code, 226, text)


# ---------------------------------------------------------------------------
# The checksum cache uses path+size+mtime: MFMT can restore the mtime.
# ---------------------------------------------------------------------------
class ChecksumCacheFindingTests(FindingCase):
    server_port = PORT + 8

    def test_hash_cache_does_not_return_the_old_content(self):
        """finding: the cache key is path+size+mtime, not inode/ctime."""
        path = make_file(self.server, "data.bin", 0o666, b"AAAAA")
        c = self.connect()
        self.assertEqual(c.cmd("MFMT 20240101000000 data.bin")[0], 213)
        code, text = c.cmd("HASH data.bin")
        self.assertEqual(code, 213, text)
        with open(path, "wb") as f:
            f.write(b"BBBBB")
        self.assertEqual(c.cmd("MFMT 20240101000000 data.bin")[0], 213)
        code, text = c.cmd("HASH data.bin")
        self.assertEqual(code, 213, text)
        self.assertIn(hashlib.sha256(b"BBBBB").hexdigest(), text)


if __name__ == "__main__":
    unittest.main()
