"""The last line of the configuration, command lines that are too long and the readonly= of the hook.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_input_parsing.py -v
Environment overrides: UFTP_BIN, UFTP_INPUT_PORT (default 2345).
"""

import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_INPUT_PORT", "2345"))


class LastLineServer(UFTPTestServer):
    """The last line of the configuration ends with the file."""

    def __init__(self, last_line, end="", **options):
        super().__init__(**options)
        self.last_line, self.end = last_line, end

    def _config_text(self):
        return super()._config_text() + self.last_line + self.end


class LastLineTests(unittest.TestCase):
    def start(self, last_line, end="", **options):
        server = LastLineServer(last_line, end, port=PORT, **options)
        self.addCleanup(server.stop)
        server.start()
        return server

    def client(self, user, password):
        c = FtpControl(PORT, user, password, timeout=10)
        self.addCleanup(c.close)
        return c

    def test_read_only_in_every_form(self):
        for line in ('READ_ONLY_0 = "true"', "READ_ONLY_0 = true", "READ_ONLY_0=true", "READ_ONLY_0 = true ", 'READ_ONLY_0 = "true" '):
            for end in ("", "\n", "\r\n", "\n\n"):
                with self.subTest(line=line, end=end):
                    server = self.start(line, end)
                    self.assertEqual(self.client(server.user, server.password).cmd("MKD d")[0], 550)
                    server.stop()

    def test_a_password_is_whole(self):
        self.start("PASSWORD_0 = secretX", extra_config={"PASSWORD_0": None})
        self.client("username", "secretX")

    def test_a_password_of_one_character(self):
        self.start("PASSWORD_0 = x", extra_config={"PASSWORD_0": None})
        self.client("username", "x")

    def test_a_password_with_spaces_in_quotes(self):
        self.start('PASSWORD_0 = "two words"', extra_config={"PASSWORD_0": None})
        self.client("username", "two words")

    def test_a_comment_or_a_name_alone_at_the_end(self):
        for line in ("# the end", "SOMETHING", "SOMETHING =", "="):
            with self.subTest(line=line):
                server = self.start(line)
                self.client(server.user, server.password)
                server.stop()

    def test_the_users_file(self):
        work = tempfile.mkdtemp(prefix="uftp-input-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        path = os.path.join(work, "users.cfg")
        with open(path, "w") as f:
            f.write('USER_0 = fileuser\nPASSWORD_0 = filepw\nHOME_0 = %s/\nREAD_ONLY_0 = "true"' % work)
        os.chmod(path, 0o600)
        self.start("# end", extra_config={"USERS_FILE": path})
        self.assertEqual(self.client("fileuser", "filepw").cmd("MKD d")[0], 550)


class LongLineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT + 1)
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        self.victim = os.path.join(self.server.home, "victim")
        open(self.victim, "w").close()

    def client(self, tls=False):
        c = FtpControl(PORT + 1, self.server.user, self.server.password, login=False, timeout=5)
        self.addCleanup(c.close)
        if tls:
            try:
                c.start_tls()
            except AssertionError as e:
                self.skipTest("no TLS in this build: %s" % e)
        c.login()
        return c

    def check_rest_of_the_line(self, tls):
        for length in (4097, 4200, 9000, 30000):
            with self.subTest(length=length):
                c = self.client(tls)
                c.sock.sendall(b"RETR " + b"A" * (length - 5))
                time.sleep(0.2)
                c.sock.sendall(b"DELE victim\r\n")
                self.assertEqual(c.read_reply()[0], 500)
                self.assertEqual(c.cmd("NOOP")[0], 200)          # one reply only, and in step
                self.assertTrue(os.path.exists(self.victim))

    def test_the_rest_of_the_line_is_not_a_command(self):
        self.check_rest_of_the_line(False)

    def test_the_rest_of_the_line_is_not_a_command_over_tls(self):
        self.check_rest_of_the_line(True)

    def test_the_commands_behind_the_line_are_executed(self):
        c = self.client()
        c.sock.sendall(b"RETR " + b"A" * 5000 + b"\r\nNOOP\r\nPWD\r\n")
        self.assertEqual([c.read_reply()[0] for _ in range(3)], [500, 200, 257])

    def test_two_long_lines(self):
        c = self.client()
        c.sock.sendall((b"B" * 6000 + b"\r\n") * 2 + b"NOOP\r\n")
        self.assertEqual([c.read_reply()[0] for _ in range(3)], [500, 500, 200])

    def test_around_the_limit(self):
        for length in (4094, 4095, 4096, 4097):
            for end in (b"\r\n", b"\n"):
                with self.subTest(length=length, end=end):
                    c = self.client()
                    c.sock.sendall(b"SIZE " + b"A" * (length - 5) + end)
                    self.assertIn(c.read_reply()[0], (500, 550))
                    self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_one_byte_at_a_time_across_the_limit(self):
        c = self.client()
        c.sock.sendall(b"RETR " + b"A" * 4080)
        for byte in b"AAAAAAAAAAAAAAAAAAAAAADELE victim\r\n":
            c.sock.sendall(bytes([byte]))
            time.sleep(0.005)
        self.assertEqual(c.read_reply()[0], 500)
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertTrue(os.path.exists(self.victim))

    def test_the_next_client_in_the_slot_starts_clean(self):
        for _ in range(3):
            c = self.client()
            c.sock.sendall(b"A" * 5000)                          # and leaves in the middle of the line
            self.assertEqual(c.read_reply()[0], 500)
            c.close()
        self.assertEqual(self.client().cmd("NOOP")[0], 200)


class HookReadOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-input-")
        os.chmod(cls.work, 0o755)
        cls.home = os.path.join(cls.work, "home")
        os.mkdir(cls.home)
        cls.value = os.path.join(cls.work, "value")
        hook = os.path.join(cls.work, "hook.sh")
        with open(hook, "w") as f:
            f.write("#!/bin/sh\ncat >/dev/null\nprintf 'home=%s\\n'\ncat '%s'\n" % (cls.home, cls.value))
        os.chmod(hook, 0o755)
        cls.server = UFTPTestServer(port=PORT + 2, extra_config={"AUTH_HOOK": hook, "MAXIMUM_LOG_FILES": 2, "MAX_CONNECTION_TRY_PER_IP": 0})
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        shutil.rmtree(cls.work, ignore_errors=True)

    def login(self, line):
        with open(self.value, "w") as f:
            f.write(line)
        c = FtpControl(PORT + 2, login=False, timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("USER hookuser")[0], 331)
        return c, c.cmd("PASS x")[0]

    def test_read_only(self):
        for value in ("1", "true", " 1", "\ttrue"):                # the spaces around the = do not matter
            c, code = self.login("readonly=%s\n" % value)
            self.assertEqual((code, c.cmd("MKD d")[0]), (230, 550), value)

    def test_not_read_only(self):
        for line in ("readonly=0\n", "readonly=false\n", ""):
            c, code = self.login(line)
            self.assertEqual((code, c.cmd("MKD d")[0]), (230, 257), line)
            os.rmdir(os.path.join(self.home, "d"))

    def test_what_is_not_a_value_is_refused(self):
        for value in ("tru", "yes", "True", "", "2", "1 ", "true,false"):
            self.assertEqual(self.login("readonly=%s\n" % value)[1], 530, repr(value))
        deadline = time.monotonic() + 3
        while "readonly=" not in self.server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertIn("readonly=", self.server.log_folder_text())

    def test_a_bad_value_with_permissions_is_refused_too(self):
        self.assertEqual(self.login("permissions=list\nreadonly=yes\n")[1], 530)


if __name__ == "__main__":
    unittest.main()
