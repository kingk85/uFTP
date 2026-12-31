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

Found in the review of 4.4.1 (fixed):
  * commands sent in clear text after AUTH TLS, before the handshake, are run and
    their login is still there in the TLS session;
  * RNTO replaces a file of a user that has no permission to overwrite;
  * QUIT during a transfer stops it (RFC 959 4.1.1: the transfer ends first);
  * MDTM is one hour ahead for the dates in summer time (RFC 3659 3.1: UTC);
  * a name with a backslash is listed without what comes before it;
  * SITE STATUS forgets the last job instead of the oldest one, after 64 jobs;
  * SIGHUP does not read the users again with DAEMON_MODE and ./uftpd.cfg;
  * APPE ignores REST (RFC 3659 5.3), RETR after a REST over the end of the file
    answers 226 and STOR leaves a hole of zeros (RFC 3659 5.3);
  * NLST of a directory gives names that RETR can not use (RFC 1123 4.1.2.7);
  * MFMT accepts a date that does not exist;
  * the log of a refused MKD has no path.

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

import calendar
import ftplib
import glob
import grp
import hashlib
import os
import pwd
import re
import shutil
import signal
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
    extra_env = {}

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=cls.server_port, idle_timeout=60, users=cls.users,
                                    extra_config=cls.extra_config, extra_env=cls.extra_env)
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


# ---------------------------------------------------------------------------
# Review of 4.4.1
# ---------------------------------------------------------------------------
class ClearTextBeforeTlsFindingTests(FindingCase):
    server_port = PORT + 9

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        c = FtpControl(cls.server_port, login=False)
        code = c.cmd("AUTH TLS")[0]
        c.close()
        if code != 234:
            cls.server.stop()
            raise unittest.SkipTest("uFTP was built without OpenSSL support")

    def session_after(self, injected):
        """AUTH TLS and `injected` in one packet, as somebody on the network can do: (clear text replies, reply to PWD
        in the TLS session, or None if the server closed it)."""
        c = FtpControl(self.server_port, login=False, timeout=5)
        self.addCleanup(c.close)
        c.sock.sendall(b"AUTH TLS\r\n" + injected)
        time.sleep(0.5)
        clear = c.sock.recv(4096)
        try:
            with tls_client_context().wrap_socket(c.sock, server_hostname=HOST) as secure:
                secure.sendall(b"PWD\r\n")
                return clear, secure.recv(4096)
        except OSError:
            return clear, None

    def test_control_nothing_injected(self):
        clear, reply = self.session_after(b"")
        self.assertTrue(clear.startswith(b"234 "), clear)
        self.assertTrue(reply.startswith(b"530 "), reply)

    def test_commands_before_the_handshake_are_not_run(self):
        login = "USER %s\r\nPASS %s\r\n" % (self.server.user, self.server.password)
        clear, reply = self.session_after(login.encode())
        self.assertEqual(clear.count(b"\r\n"), 1, clear)            # the 234 and nothing else
        self.assertFalse((reply or b"").startswith(b"257"), reply)  # nobody has logged in


    def test_a_half_command_before_the_handshake_is_forgotten(self):
        clear, reply = self.session_after(b"NOOP\r\nXX")
        self.assertEqual(clear.count(b"\r\n"), 1, clear)
        self.assertTrue(reply.startswith(b"530 "), reply)           # PWD, not XXPWD (500)


class RenameOverAFileFindingTests(FindingCase):
    server_port = PORT + 9
    extra_config = {"PERMISSIONS_0": "list,download,upload,rename"}

    def test_control_rename_to_a_new_name(self):
        make_file(self.server, "mine", 0o644, b"mine")
        c = self.connect()
        self.assertEqual(c.cmd("RNFR mine")[0], 350)
        self.assertEqual(c.cmd("RNTO new")[0], 250)

    def test_rename_does_not_overwrite_without_the_permission(self):
        make_file(self.server, "mine", 0o644, b"mine")
        path = make_file(self.server, "other", 0o644, b"other")
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("STOR other")[0], 550)               # the same user can not do it with STOR
        data.close()
        self.assertEqual(c.cmd("RNFR mine")[0], 350)
        code, text = c.cmd("RNTO other")
        self.assertGreaterEqual(code, 500, text)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"other")
        self.assertEqual(c.cmd("RNTO new")[0], 503)                 # the refusal ends the rename

    def test_rename_does_not_replace_a_link_or_a_directory(self):
        make_file(self.server, "mine", 0o644, b"mine")
        os.symlink("nowhere", os.path.join(self.server.home, "link"))
        make_dir(self.server, "from", 0o755)
        make_dir(self.server, "empty", 0o755)
        c = self.connect()
        for source, destination in (("mine", "link"), ("from", "empty")):
            self.assertEqual(c.cmd("RNFR " + source)[0], 350)
            self.assertEqual(c.cmd("RNTO " + destination)[0], 550)
            self.assertTrue(os.path.exists(os.path.join(self.server.home, source)))
        self.assertTrue(os.path.islink(os.path.join(self.server.home, "link")))

    def test_rename_to_the_same_name_is_not_an_overwrite(self):
        make_file(self.server, "mine", 0o644, b"mine")
        c = self.connect()
        self.assertEqual(c.cmd("RNFR mine")[0], 350)
        self.assertEqual(c.cmd("RNTO mine")[0], 250)


class RenameWithTheOverwritePermissionTests(FindingCase):
    server_port = PORT + 9
    extra_config = {"PERMISSIONS_0": "rename,overwrite"}

    def test_rename_replaces_a_file(self):
        make_file(self.server, "mine", 0o644, b"mine")
        path = make_file(self.server, "other", 0o644, b"other")
        c = self.connect()
        self.assertEqual(c.cmd("RNFR mine")[0], 350)
        self.assertEqual(c.cmd("RNTO other")[0], 250)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"mine")


class QuitDuringATransferFindingTests(FindingCase):
    """RFC 959 4.1.1, QUIT: "If file transfer is in progress, the connection will remain open for result response and the
    server will then close it"."""
    server_port = PORT + 9
    extra_config = {"TLS_REQUIRE_SESSION_REUSE": "false"}           # ftplib does not resume the session
    SIZE = 32 << 20

    def replies_until_closed(self, c):
        codes = []
        try:
            while True:
                codes.append(c.read_reply()[0])
        except (EOFError, OSError):
            return codes

    def test_a_download_ends_before_the_connection_is_closed(self):
        with open(os.path.join(self.server.home, "big"), "wb") as f:
            f.truncate(self.SIZE)
        c = self.connect()
        data = c.pasv()
        data.settimeout(10)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        c.send("QUIT")
        received = 0
        while True:
            part = data.recv(1 << 20)
            if not part:
                break
            received += len(part)
        self.assertEqual(received, self.SIZE)
        self.assertEqual(self.replies_until_closed(c), [226, 221])

    def test_an_upload_ends_before_the_connection_is_closed(self):
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("STOR up")[0], 150)
        data.sendall(b"a" * 1000)
        c.send("QUIT")
        time.sleep(0.5)
        try:
            for _ in range(20):
                data.sendall(b"b" * 1000)
                time.sleep(0.01)
        except OSError as e:
            self.fail("the upload was stopped: %r" % e)
        data.close()
        self.assertEqual(self.replies_until_closed(c), [226, 221])
        self.assertEqual(os.path.getsize(os.path.join(self.server.home, "up")), 21000)

    def upload_in_progress(self):
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("STOR up")[0], 150)
        data.sendall(b"a" * 1000)
        self.addCleanup(data.close)
        return c, data

    def test_the_commands_after_quit_are_not_run(self):
        c, data = self.upload_in_progress()
        c.sock.sendall(b"QUIT\r\nMKD one\r\n")
        time.sleep(0.3)
        c.sock.sendall(b"MKD two\r\n")
        time.sleep(0.3)
        data.close()
        self.assertEqual(self.replies_until_closed(c), [226, 221])
        self.assertEqual(os.listdir(self.server.home), ["up"])

    def test_the_end_of_the_connection_after_quit_stops_the_transfer(self):
        c, data = self.upload_in_progress()
        c.send("QUIT")
        time.sleep(0.2)
        c.close()
        data.settimeout(5)
        try:
            self.assertEqual(data.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_the_other_clients_are_served_meanwhile(self):
        c, data = self.upload_in_progress()
        c.send("QUIT")
        other = self.connect()
        started = time.monotonic()
        for _ in range(20):
            self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertLess(time.monotonic() - started, 1)
        data.close()
        started = time.monotonic()
        self.assertEqual(self.replies_until_closed(c), [226, 221])
        self.assertLess(time.monotonic() - started, 1)              # not at the end of a long wait of the loop

    def test_transfer_and_quit_in_one_packet(self):
        make_file(self.server, "f", 0o644, b"content")
        for command, expected in (("RETR f", b"content"), ("NLST", b"f\r\n")):
            c = self.connect()
            data = c.pasv()
            data.settimeout(5)
            c.sock.sendall(("%s\r\nQUIT\r\n" % command).encode())
            self.assertEqual(data.recv(100), expected)
            data.close()
            self.assertEqual(self.replies_until_closed(c), [150, 226, 221])

    def test_transfer_and_quit_in_one_packet_in_active_mode(self):
        make_file(self.server, "f", 0o644, b"content")
        c = self.connect()
        with socket.create_server((HOST, 0)) as listener:
            listener.settimeout(5)
            port = listener.getsockname()[1]
            self.assertEqual(c.cmd("PORT 127,0,0,1,%d,%d" % (port // 256, port % 256))[0], 200)
            c.sock.sendall(b"RETR f\r\nQUIT\r\n")
            data = listener.accept()[0]
            data.settimeout(5)
            self.assertEqual(data.recv(100), b"content")
            data.close()
        self.assertEqual(self.replies_until_closed(c), [150, 226, 221])

    def test_quit_during_a_transfer_with_tls(self):
        with open(os.path.join(self.server.home, "big"), "wb") as f:
            f.truncate(self.SIZE)
        ftp = ftplib.FTP_TLS(context=tls_client_context(), timeout=10)
        self.addCleanup(ftp.close)
        ftp.connect(HOST, self.server_port)
        try:
            ftp.login(self.server.user, self.server.password)
        except ftplib.error_perm as e:
            self.skipTest("uFTP was built without OpenSSL support (%s)" % e)
        ftp.prot_p()
        with ftp.transfercmd("RETR big") as data:
            ftp.putcmd("QUIT")
            received = 0
            while True:
                part = data.recv(1 << 20)
                if not part:
                    break
                received += len(part)
        self.assertEqual(received, self.SIZE)
        self.assertEqual(ftp.getmultiline()[:3], "226")
        self.assertEqual(ftp.getmultiline()[:3], "221")
        self.assertRaises(EOFError, ftp.getmultiline)

    def test_quit_does_not_wait_for_ever_for_a_data_connection(self):
        make_file(self.server, "f", 0o644, b"content")
        c = self.connect()
        c.sock.settimeout(15)
        self.assertEqual(c.cmd("PASV")[0], 227)                     # and nobody connects
        self.assertEqual(c.cmd("RETR f")[0], 150)
        started = time.monotonic()
        c.send("QUIT")
        self.assertIn(221, self.replies_until_closed(c))
        self.assertLess(time.monotonic() - started, 10)

    def test_quit_with_a_data_connection_and_no_transfer_is_at_once(self):
        c = self.connect()
        data = c.pasv()
        self.addCleanup(data.close)
        started = time.monotonic()
        c.send("QUIT")
        self.assertEqual(self.replies_until_closed(c), [221])
        self.assertLess(time.monotonic() - started, 1)


class SummerTimeFindingTests(FindingCase):
    server_port = PORT + 9
    extra_env = {"TZ": "CET-1CEST,M3.5.0,M10.5.0/3"}

    def mdtm(self, when):
        os.utime(make_file(self.server, "f", 0o644), (when, when))
        return self.connect().cmd("MDTM f")[1].strip()

    def test_control_mdtm_in_winter(self):
        self.assertEqual(self.mdtm(calendar.timegm((2026, 1, 10, 12, 0, 0))), "213 20260110120000")

    def test_mdtm_in_summer_is_utc(self):
        self.assertEqual(self.mdtm(calendar.timegm((2026, 7, 10, 12, 0, 0))), "213 20260710120000")

    def test_the_change_of_the_hour(self):
        for when in ((2026, 3, 29, 0, 59, 59), (2026, 3, 29, 1, 0, 0), (2026, 10, 25, 0, 30, 0), (2026, 10, 25, 1, 30, 0)):
            self.assertEqual(self.mdtm(calendar.timegm(when)), "213 %04d%02d%02d%02d%02d%02d" % when)

    def test_the_dates_of_list_are_utc(self):
        for when, day in (((2026, 7, 10, 22, 30, 0), b"Jul 10 2026"), ((2026, 1, 10, 23, 30, 0), b"Jan 10 2026")):
            seconds = calendar.timegm(when)
            os.utime(make_file(self.server, "f", 0o644), (seconds, seconds))
            c = self.connect()
            self.assertIn(day, c.download("LIST", c.pasv())[1])

    def test_mfmt_and_mdtm_agree(self):
        make_file(self.server, "f", 0o644)
        c = self.connect()
        self.assertEqual(c.cmd("MFMT 20260710120000 f")[0], 213)
        self.assertEqual(c.cmd("MDTM f")[1].strip(), "213 20260710120000")


class BackslashFindingTests(FindingCase):
    server_port = PORT + 9

    def test_a_name_with_a_backslash_is_listed_whole(self):
        make_file(self.server, "a\\b.txt", 0o644)
        c = self.connect()
        self.assertEqual(c.cmd("SIZE a\\b.txt")[0], 213)
        for command in ("NLST", "LIST", "MLSD"):
            code, listing = c.download(command, c.pasv())
            self.assertEqual(code, 226)
            self.assertTrue(listing.endswith(b"a\\b.txt\r\n"), (command, listing))


class SiteJobsFindingTests(FindingCase):
    server_port = PORT + 9
    JOBS = 66                                                       # the server remembers 64

    @classmethod
    def setUpClass(cls):
        work = tempfile.mkdtemp(prefix="uftp-finding-")
        cls.addClassCleanup(shutil.rmtree, work, ignore_errors=True)
        script = os.path.join(work, "job.sh")
        with open(script, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(script, 0o755)
        cls.extra_config = {"SITE_COMMAND_j": script, "PERMISSIONS_0": "list,run"}
        super().setUpClass()

    def test_the_oldest_job_is_the_one_forgotten(self):
        c = self.connect()
        jobs = []
        deadline = time.monotonic() + 40
        while len(jobs) < self.JOBS:
            self.assertLess(time.monotonic(), deadline)
            code, text = c.cmd("SITE RUN j")
            if code == 250:
                jobs.append(int(re.search(r"Job (\d+)", text).group(1)))
            else:
                time.sleep(0.02)                                    # one job at a time for each user
        forgotten = [job for job in jobs if c.cmd("SITE STATUS %d" % job)[0] != 250]
        self.assertEqual(forgotten, jobs[:2])


class DaemonReloadFindingTests(unittest.TestCase):
    server_port = PORT + 10

    def test_the_users_are_read_again_with_a_relative_configuration(self):
        self.reload_the_users_of_a_daemon(users_file=False)

    def test_the_users_are_read_again_with_a_relative_users_file(self):
        self.reload_the_users_of_a_daemon(users_file=True)

    def reload_the_users_of_a_daemon(self, users_file):
        """uFTP started in the folder of its uftpd.cfg, with DAEMON_MODE: the daemon moves to /."""
        work = tempfile.mkdtemp(prefix="uftp-finding-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        os.makedirs(os.path.join(work, "home"))
        os.makedirs(os.path.join(work, "log"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-keyout", "key.pem", "-out", "cert.pem"], cwd=work, check=True, capture_output=True)
        with open(os.path.join(work, "uftpd.cfg"), "w") as f:
            f.write("FTP_PORT = %d\nDAEMON_MODE = true\nRESPAWN_PROCESS = false\nSINGLE_INSTANCE = false\nLOG_FOLDER = ./log/\n"
                    "MAXIMUM_LOG_FILES = 1\nCERTIFICATE_PATH = cert.pem\nPRIVATE_CERTIFICATE_PATH = key.pem\n"
                    "USER_0 = first\nPASSWORD_0 = pw\nHOME_0 = ./home/\n" % self.server_port)
            if users_file:
                f.write("USERS_FILE = ./users.cfg\n")
        os.chmod(os.path.join(work, "uftpd.cfg"), 0o600)
        edited = os.path.join(work, "users.cfg" if users_file else "uftpd.cfg")
        if users_file:
            with open(edited, "w") as f:
                f.write("USER_0 = third\nPASSWORD_0 = pw\nHOME_0 = ./home/\n")
            os.chmod(edited, 0o600)
        subprocess.run([DEFAULT_BIN], cwd=work, check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        pid = int(self.log_match(work, r"\[pid (\d+)\] \[INFO\] uFTP .* listening on port").group(1))
        self.addCleanup(os.kill, pid, signal.SIGKILL)
        with open(edited, "a") as f:
            f.write("USER_1 = second\nPASSWORD_1 = pw\nHOME_1 = ./home/\n")
        os.kill(pid, signal.SIGHUP)
        line = self.log_match(work, r"SIGHUP: (.*users.*) - File").group(1)
        self.assertEqual(line, "users read again (%d)" % (3 if users_file else 2))
        c = FtpControl(self.server_port, "second", PASSWORD)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("PWD")[0], 257)

    def log_match(self, work, expression):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            for path in glob.glob(os.path.join(work, "log", "uftpLog_*")):
                with open(path, errors="replace") as f:
                    found = re.search(expression, f.read())
                if found:
                    return found
            time.sleep(0.05)
        self.fail("not in the log: " + expression)


class RfcFindingTests(FindingCase):
    server_port = PORT + 9
    extra_config = {"MAXIMUM_LOG_FILES": 1}

    def test_appe_after_rest_is_like_stor_or_is_refused(self):
        """RFC 3659 5.3: "If APPE (append) is permitted, it MUST act identically to STOR when a restart marker has been set"."""
        path = make_file(self.server, "f", 0o644, b"0123456789")
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("REST 4")[0], 350)
        code = c.upload("APPE f", data, b"AB")
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"0123AB6789" if code == 226 else b"0123456789")

    def test_appe_after_rest_does_not_make_a_file(self):
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("REST 4")[0], 350)
        self.assertGreaterEqual(c.upload("APPE new", data, b"AB"), 500)     # as STOR
        self.assertEqual(os.listdir(self.server.home), [])

    def test_rest_is_for_one_appe(self):
        path = make_file(self.server, "f", 0o644, b"0123456789")
        c = self.connect()
        for command, data in (("REST 4", b"AB"), ("REST 0", b"C"), ("NOOP", b"D")):
            connection = c.pasv()
            c.cmd(command)
            self.assertEqual(c.upload("APPE f", connection, data), 226)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"0123AB6789CD")

    def test_an_upload_over_the_end_of_the_file_is_an_error(self):
        """It left a hole of zeros in the file, with 226 (RFC 3659 5.3, as for RETR)."""
        for command in ("STOR", "APPE"):
            for content in (b"0123456789", b""):
                path = make_file(self.server, "f", 0o644, content)
                c = self.connect()
                data = c.pasv()
                self.assertEqual(c.cmd("REST %d" % (len(content) + 1))[0], 350)
                self.assertEqual(c.upload(command + " f", data, b"AB"), 554, command)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), content)
                self.assertEqual(c.upload("STOR f", c.pasv(), b"new"), 226)     # the offset is forgotten
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), b"new")

    def test_control_an_upload_goes_on_from_the_end_of_the_file(self):
        for command in ("STOR", "APPE"):
            path = make_file(self.server, "f", 0o644, b"0123456789")
            c = self.connect()
            data = c.pasv()
            self.assertEqual(c.cmd("REST 10")[0], 350)
            self.assertEqual(c.upload(command + " f", data, b"AB"), 226)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"0123456789AB")

    def test_control_rest_at_the_end_of_the_file(self):
        make_file(self.server, "f", 0o644, b"0123456789")
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("REST 10")[0], 350)
        self.assertEqual(c.download("RETR f", data), (226, b""))

    def test_rest_over_the_end_of_the_file_is_an_error(self):
        """RFC 3659 5.3: "restart marker out of range [...] will cause that transfer request to be rejected with an error"."""
        make_file(self.server, "f", 0o644, b"0123456789")
        c = self.connect()
        data = c.pasv()
        self.assertEqual(c.cmd("REST 11")[0], 350)
        code, received = c.download("RETR f", data)
        self.assertEqual(received, b"")
        self.assertGreaterEqual(code, 400)
        self.assertEqual(c.download("RETR f", c.pasv()), (226, b"0123456789"))      # and the offset is forgotten

    def test_the_names_of_nlst_can_be_used_in_retr(self):
        """RFC 1123 4.1.2.7: NLST gives "legal pathnames, such that the server can use them directly as the arguments of
        subsequent data transfer commands"."""
        make_dir(self.server, "d", 0o755)
        make_file(self.server, "d/f", 0o644, b"content")
        c = self.connect()
        for command in ("NLST d", "NLST d/f"):
            code, listing = c.download(command, c.pasv())
            self.assertEqual(code, 226)
            name = listing.decode().strip()
            self.assertEqual(c.download("RETR " + name, c.pasv()), (226, b"content"), (command, name))

    def test_the_names_of_nlst_follow_the_argument(self):
        make_dir(self.server, "d", 0o755)
        make_dir(self.server, "a b", 0o755)
        make_file(self.server, "d/f", 0o644)
        make_file(self.server, "d/.h", 0o644)
        make_file(self.server, "a b/f", 0o644)
        c = self.connect()
        for command, expected in (("NLST", ["a b", "d"]), ("NLST d", ["d/f"]), ("NLST d/", ["d/f"]), ("NLST /d", ["/d/f"]),
                                  ("NLST -A d", ["d/.h", "d/f"]), ("NLST a b", ["a b/f"]), ("NLST /", ["/a b", "/d"]),
                                  ("NLST .", ["./a b", "./d"])):
            code, listing = c.download(command, c.pasv())
            self.assertEqual((code, listing.decode().splitlines()), (226, expected), command)
        c.cmd("CWD d")
        self.assertEqual(c.download("NLST", c.pasv()), (226, b"f\r\n"))
        self.assertEqual(c.download("NLST ..", c.pasv()), (226, b"../a b\r\n../d\r\n"))
        self.assertTrue(c.download("LIST /d", c.pasv())[1].endswith(b" f\r\n"))     # LIST and MLSD keep the name alone
        self.assertTrue(c.download("MLSD /d", c.pasv())[1].endswith(b" f\r\n"))

    def test_mfmt_refuses_a_date_that_does_not_exist(self):
        path = make_file(self.server, "f", 0o644)
        before = os.stat(path).st_mtime
        c = self.connect()
        for date in ("20260231120000", "20250229120000", "20260431120000", "21000229120000", "20260100120000"):
            code, text = c.cmd("MFMT %s f" % date)
            self.assertEqual(code, 501, text)
        self.assertEqual(os.stat(path).st_mtime, before)
        self.assertEqual(c.cmd("MFMT 20240229120000 f")[0], 213)    # leap years
        self.assertEqual(c.cmd("MFMT 20000229120000 f")[0], 213)

    def test_the_log_of_a_refused_mkd_has_the_path(self):
        self.assertEqual(self.connect().cmd("MKD missing/new")[0], 550)
        deadline = time.monotonic() + 5
        while "MKD wrong path" not in self.server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        line = [x for x in self.server.log_folder_text().splitlines() if "MKD wrong path" in x][-1]
        self.assertIn("MKD wrong path: missing/new", line)


if __name__ == "__main__":
    unittest.main()
