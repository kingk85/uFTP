"""PERMISSIONS_n and READ_ONLY_n: what a user of the configuration file may do (default: everything, as before).

  PERMISSIONS_n = list,download,upload,overwrite,delete,rename,mkdir,chmod   (any of them, or all, or none; commas, no spaces)
  READ_ONLY_n = true                                                          (the same as list,download)

  list       LIST, NLST, MLSD, MLST, and STAT of a path
  download   RETR
  upload     STOR and APPE of a file that does not exist yet
  overwrite  STOR and APPE of a file that exists
  delete     DELE and RMD
  rename     RNFR and RNTO
  mkdir      MKD
  chmod      SITE CHMOD
  SIZE and MDTM need list or download. Moving around (CWD, CDUP, PWD) is always allowed.
A command that is not allowed is answered 550 "Permission denied: this account can not ..." (a transfer before the 150) and is written to the
log. A name that is not a permission, READ_ONLY_n that is not true or false, or READ_ONLY_n = true together with PERMISSIONS_n, stops the server at start.
An empty value counts as not set (the reader of the configuration drops it): to forbid everything write `none`.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_user_permissions.py -v
Environment overrides:  UFTP_BIN, UFTP_PERMISSIONS_PORT (default 2185)
"""
import os
import shutil
import stat
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory  # noqa: E402

PORT = int(os.environ.get("UFTP_PERMISSIONS_PORT", "2185"))
PASSWORD = "pw"
USERS = ["full", "viewer", "dropbox", "overwriter", "deleter", "renamer", "chmodder", "nothing", "everything"]
CONFIG = {
    "READ_ONLY_1": "true",
    "PERMISSIONS_2": "upload,mkdir",
    "PERMISSIONS_3": "list,download,upload,overwrite",
    "PERMISSIONS_4": "list,delete",
    "PERMISSIONS_5": "list,rename",
    "PERMISSIONS_6": "list,chmod",
    "PERMISSIONS_7": "none",
    "PERMISSIONS_8": "ALL",
    "MAXIMUM_LOG_FILES": 1,
}


class PermissionTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT, idle_timeout=60, users=[(name, PASSWORD) for name in USERS], extra_config=CONFIG)
        try:
            cls.server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        home = self.server.home
        empty_directory(home)
        with open(os.path.join(home, "data.txt"), "wb") as f:
            f.write(b"original")
        os.chmod(os.path.join(home, "data.txt"), 0o666)
        os.mkdir(os.path.join(home, "folder"))
        os.chmod(os.path.join(home, "folder"), 0o777)
        with open(os.path.join(home, "move.txt"), "wb") as f:
            f.write(b"move me")
        os.chmod(os.path.join(home, "move.txt"), 0o666)

    def login(self, user):
        c = FtpControl(PORT, user, PASSWORD)
        self.addCleanup(c.close)
        return c

    def path(self, name):
        return os.path.join(self.server.home, name)

    def content(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    # a transfer: the data connection is opened first, then the command
    def refused(self, c, command, code=550):
        data = c.pasv()
        self.addCleanup(data.close)
        reply_code, text = c.cmd(command)
        self.assertEqual(reply_code, code, f"{command!r} -> {text!r}")
        return text

    def assertRefused(self, c, command):
        text = c.cmd(command)
        self.assertEqual(text[0], 550, f"{command!r} -> {text!r}")
        self.assertIn("Permission denied", text[1])
        self.assertIn("can not", text[1])

    # ---------------------------------------------------------------------------------
    def test_a_user_without_options_can_do_everything(self):
        c = self.login("full")
        self.assertEqual(c.download("LIST", c.pasv())[0], 226)
        self.assertEqual(c.download("RETR data.txt", c.pasv()), (226, b"original"))
        self.assertEqual(c.upload("STOR new.txt", c.pasv(), b"new"), 226)
        self.assertEqual(c.upload("STOR data.txt", c.pasv(), b"changed"), 226)
        self.assertEqual(c.upload("APPE data.txt", c.pasv(), b"+more"), 226)
        self.assertEqual(c.cmd("MKD made")[0], 257)
        self.assertEqual(c.cmd("RNFR move.txt")[0], 350)
        self.assertEqual(c.cmd("RNTO moved.txt")[0], 250)
        self.assertEqual(c.cmd("SITE CHMOD 644 data.txt")[0], 200)
        self.assertEqual(c.cmd("DELE new.txt")[0], 250)
        self.assertEqual(c.cmd("RMD made")[0], 250)

    def test_read_only_reads_and_nothing_else(self):
        c = self.login("viewer")
        self.assertEqual(c.download("LIST", c.pasv())[0], 226)
        self.assertEqual(c.download("NLST", c.pasv())[0], 226)
        self.assertEqual(c.download("RETR data.txt", c.pasv()), (226, b"original"))
        self.assertEqual(c.cmd("SIZE data.txt")[0], 213)
        self.assertEqual(c.cmd("MDTM data.txt")[0], 213)
        self.assertEqual(c.cmd("CWD folder")[0], 250)
        self.assertEqual(c.cmd("CDUP")[0], 250)
        self.assertEqual(c.cmd("PWD")[0], 257)
        for command in ("STOR new.txt", "STOR data.txt", "APPE data.txt"):
            self.refused(c, command)
        for command in ("DELE data.txt", "RMD folder", "MKD made", "RNFR move.txt", "SITE CHMOD 600 data.txt"):
            self.assertRefused(c, command)
        self.assertEqual(self.content("data.txt"), b"original")
        self.assertFalse(os.path.exists(self.path("new.txt")))
        self.assertFalse(os.path.exists(self.path("made")))
        self.assertTrue(os.path.isdir(self.path("folder")))
        self.assertEqual(stat.S_IMODE(os.stat(self.path("data.txt")).st_mode), 0o666)

    def test_a_refused_transfer_says_why_before_the_150(self):
        c = self.login("viewer")
        text = self.refused(c, "STOR new.txt")
        self.assertIn("Permission denied", text)
        self.assertIn("upload", text)
        self.assertIn("overwrite", self.refused(c, "STOR data.txt"))

    def test_a_drop_box_receives_and_shows_nothing(self):
        c = self.login("dropbox")
        self.assertEqual(c.upload("STOR new.txt", c.pasv(), b"dropped"), 226)
        self.assertEqual(self.content("new.txt"), b"dropped")
        self.assertEqual(c.cmd("MKD made")[0], 257)
        for command in ("LIST", "NLST", "MLSD", "RETR data.txt", "STOR data.txt", "APPE data.txt"):
            self.refused(c, command)
        for command in ("DELE new.txt", "SIZE data.txt", "MDTM data.txt", "RNFR move.txt", "SITE CHMOD 600 data.txt"):
            self.assertRefused(c, command)
        self.assertEqual(self.content("data.txt"), b"original")

    def test_overwrite_is_separate_from_upload(self):
        c = self.login("overwriter")
        self.assertEqual(c.upload("STOR data.txt", c.pasv(), b"changed"), 226)
        self.assertEqual(c.upload("APPE data.txt", c.pasv(), b"+more"), 226)
        self.assertEqual(self.content("data.txt"), b"changed+more")
        self.assertEqual(c.upload("STOR fresh.txt", c.pasv(), b"fresh"), 226)
        self.assertRefused(c, "DELE data.txt")

    def test_delete_covers_files_and_directories_only(self):
        c = self.login("deleter")
        self.assertEqual(c.cmd("DELE data.txt")[0], 250)
        self.assertEqual(c.cmd("RMD folder")[0], 250)
        self.assertFalse(os.path.exists(self.path("data.txt")))
        self.assertRefused(c, "MKD made")
        self.refused(c, "STOR again.txt")

    def test_rename_needs_the_rename_permission(self):
        c = self.login("renamer")
        self.assertEqual(c.cmd("RNFR move.txt")[0], 350)
        self.assertEqual(c.cmd("RNTO moved.txt")[0], 250)
        self.assertTrue(os.path.exists(self.path("moved.txt")))
        self.assertRefused(c, "DELE moved.txt")

    def test_chmod_needs_the_chmod_permission(self):
        c = self.login("chmodder")
        self.assertEqual(c.cmd("SITE CHMOD 640 data.txt")[0], 200)
        self.assertEqual(stat.S_IMODE(os.stat(self.path("data.txt")).st_mode), 0o640)
        self.assertRefused(c, "DELE data.txt")

    def test_none_can_log_in_and_move_around_only(self):
        c = self.login("nothing")
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertEqual(c.cmd("PWD")[0], 257)
        self.assertEqual(c.cmd("CWD folder")[0], 250)
        for command in ("LIST", "RETR data.txt", "STOR new.txt"):
            self.refused(c, command)
        for command in ("DELE data.txt", "MKD made", "SIZE data.txt"):
            self.assertRefused(c, command)

    def test_all_is_everything_and_names_are_not_case_sensitive(self):
        c = self.login("everything")
        self.assertEqual(c.upload("STOR data.txt", c.pasv(), b"changed"), 226)
        self.assertEqual(c.cmd("DELE data.txt")[0], 250)

    def test_the_refusal_is_written_to_the_log(self):
        c = self.login("viewer")
        self.assertRefused(c, "DELE data.txt")
        deadline = time.monotonic() + 5
        while "no permission" not in self.server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        text = self.server.log_folder_text()
        self.assertIn("no permission to delete", text)
        self.assertIn("viewer", text)

    def test_the_permissions_are_the_ones_of_the_user_who_logs_in(self):
        c = self.login("viewer")
        self.assertRefused(c, "MKD made")
        c.send("USER full")
        c.read_reply()
        c.send(f"PASS {PASSWORD}")
        code = c.read_reply()[0]
        if code != 230:
            self.skipTest("this server does not log in again on the same connection")
        self.assertEqual(c.cmd("MKD made")[0], 257)


class ConfigurationTests(unittest.TestCase):
    port = PORT + 1

    def stops(self, **config):
        server = UFTPTestServer(port=self.port, idle_timeout=60, extra_config=dict(config, MAXIMUM_LOG_FILES=1))
        self.addCleanup(server.stop)
        try:
            status = server.run_until_exit(timeout=4)
        except Exception as error:
            if error.__class__.__name__ == "TimeoutExpired":
                self.fail(f"the server started with {config}")
            raise
        self.assertNotEqual(status, 0)
        text = server.read_log() + server.log_folder_text()
        server.stop()
        return text

    def test_a_name_that_is_not_a_permission_stops_the_server(self):
        text = self.stops(PERMISSIONS_0="upload,uplod")
        self.assertIn("PERMISSIONS_0", text)
        self.assertIn("uplod", text)

    def test_read_only_together_with_permissions_stops_the_server(self):
        self.assertIn("READ_ONLY_0", self.stops(READ_ONLY_0="true", PERMISSIONS_0="list"))

    def test_an_empty_value_is_the_same_as_not_set_so_nothing_is_written_for_none(self):
        """The configuration reader drops a value that is empty: the option is not set. To forbid everything the word is `none`."""
        server = UFTPTestServer(port=self.port, idle_timeout=60, extra_config={"PERMISSIONS_0": ""})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(self.port, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.upload("STOR any.txt", c.pasv(), b"x"), 226)

    def test_read_only_must_be_true_or_false(self):
        self.assertIn("READ_ONLY_0", self.stops(READ_ONLY_0="yes"))

    def test_read_only_false_is_everything(self):
        server = UFTPTestServer(port=self.port, idle_timeout=60, extra_config={"READ_ONLY_0": "false"})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(self.port, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.upload("STOR any.txt", c.pasv(), b"x"), 226)


if __name__ == "__main__":
    unittest.main()
