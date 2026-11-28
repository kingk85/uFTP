"""The permissions of the files in HASH/X*, MFMT, DELE, RMD and the rename, and RMD of the home.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_file_permissions.py -v
Environment overrides: UFTP_BIN, UFTP_FILE_PERMISSIONS_PORT (default 2340).
"""

import grp
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory  # noqa: E402
from test_review_findings import other_owner  # noqa: E402

PORT = int(os.environ.get("UFTP_FILE_PERMISSIONS_PORT", "2340"))
CHECKSUMS = ("HASH", "XCRC", "XMD5", "XSHA1", "XSHA256")


class Case(unittest.TestCase):
    port = PORT
    extra_config = {}

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=cls.port, extra_config=cls.extra_config)
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        os.makedirs(self.server.home, exist_ok=True)
        for root, names, _ in os.walk(self.server.home):
            for name in names:
                if not os.path.islink(os.path.join(root, name)):
                    os.chmod(os.path.join(root, name), 0o755)
        empty_directory(self.server.home)
        self.c = FtpControl(self.port, self.server.user, self.server.password, timeout=10)
        self.addCleanup(self.c.close)

    def path(self, name):
        return os.path.join(self.server.home, name)

    def file(self, name, mode, content=b"content"):
        with open(self.path(name), "wb") as f:
            f.write(content)
        os.chmod(self.path(name), mode)

    def directory(self, name, mode):
        os.mkdir(self.path(name))
        os.chmod(self.path(name), mode)

    def expect(self, command, code):
        got, text = self.c.cmd(command)
        self.assertEqual(got, code, "%s: %s" % (command, text))


@unittest.skipIf(other_owner() is None, "no other account (nobody) to configure as owner")
class OwnerTests(Case):
    owner = other_owner()
    extra_config = {"USER_NAME_OWNER_0": owner[0] if owner else "", "GROUP_NAME_OWNER_0": owner[1] if owner else ""}

    def test_checksums_need_to_read_the_file(self):
        self.file("private", 0o600)
        for command in CHECKSUMS:
            self.expect(f"{command} private", 550)

    def test_a_checksum_in_the_cache_is_not_given_either(self):
        self.file("f", 0o644)
        for command in CHECKSUMS:
            self.assertIn(self.c.cmd(f"{command} f")[0], (213, 250))
        os.chmod(self.path("f"), 0o600)
        for command in CHECKSUMS:
            self.expect(f"{command} f", 550)

    def test_mfmt_needs_to_write_the_file(self):
        self.file("f", 0o644)
        before = os.stat(self.path("f")).st_mtime
        self.expect("MFMT 20240101000000 f", 550)
        self.assertEqual(os.stat(self.path("f")).st_mtime, before)

    def test_dele_needs_to_write_the_directory(self):
        self.directory("locked", 0o755)
        self.file("locked/f", 0o666)
        self.expect("DELE locked/f", 550)
        self.assertTrue(os.path.exists(self.path("locked/f")))

    def test_dele_of_a_link_needs_to_write_the_directory(self):
        self.directory("locked", 0o755)
        os.symlink("nowhere", self.path("locked/dangling"))
        self.expect("DELE locked/dangling", 550)
        self.assertTrue(os.path.islink(self.path("locked/dangling")))

    def test_rmd_needs_to_write_the_parent(self):
        self.directory("locked", 0o755)
        self.directory("locked/sub", 0o777)
        self.expect("RMD locked/sub", 550)
        self.expect("XRMD locked/sub", 550)
        self.assertTrue(os.path.isdir(self.path("locked/sub")))

    def test_rename_needs_to_write_the_directory_of_the_source(self):
        self.directory("locked", 0o755)
        self.directory("open", 0o777)
        self.file("locked/f", 0o666)
        self.directory("locked/sub", 0o777)
        os.symlink("nowhere", self.path("locked/dangling"))
        for name in ("f", "sub", "dangling"):
            self.expect(f"RNFR locked/{name}", 550)
            self.expect(f"RNTO open/{name}", 503)
            self.assertTrue(os.path.lexists(self.path(f"locked/{name}")))

    def test_the_directory_of_the_source_is_looked_at_again_by_rnto(self):
        self.directory("dir", 0o777)
        self.directory("open", 0o777)
        for name in ("f", "dangling"):
            os.chmod(self.path("dir"), 0o777)
            if name == "f":
                self.file("dir/f", 0o666)
            else:
                os.symlink("nowhere", self.path("dir/dangling"))
            self.expect(f"RNFR dir/{name}", 350)
            os.chmod(self.path("dir"), 0o755)
            self.expect(f"RNTO open/{name}", 550)
            self.assertTrue(os.path.lexists(self.path(f"dir/{name}")))

    def test_where_the_user_may_everything_works(self):
        self.directory("open", 0o777)
        self.file("open/f", 0o666)
        for command in CHECKSUMS:
            self.assertIn(self.c.cmd(f"{command} open/f")[0], (213, 250))
        self.expect("MFMT 20240101000000 open/f", 213)
        self.expect("RNFR open/f", 350)
        self.expect("RNTO open/g", 250)
        self.expect("DELE open/g", 250)
        os.symlink("nowhere", self.path("open/dangling"))
        self.expect("RNFR open/dangling", 350)
        self.expect("RNTO open/moved", 250)
        self.expect("DELE open/moved", 250)
        self.directory("open/sub", 0o777)
        self.expect("RMD open/sub", 250)


@unittest.skipIf(other_owner() is None or os.geteuid() == 0 or os.getegid() == 0, "needs a normal account and another one")
class RootGroupTests(Case):
    """Owner nobody, group root: root is the user 0, the group 0 gives the bits of the group like any other group."""

    port = PORT + 2
    extra_config = {"USER_NAME_OWNER_0": other_owner()[0] if other_owner() else "", "GROUP_NAME_OWNER_0": "root"}

    def test_the_files_of_others_are_not_open(self):
        self.file("private", 0o660)                              # of the test account and its group
        data = self.c.pasv()
        self.addCleanup(data.close)
        self.expect("RETR private", 550)
        self.expect("STOR private", 550)
        self.expect("DELE private", 550)
        self.expect("HASH private", 550)

    def test_what_others_may_do_is_still_possible(self):
        self.directory("open", 0o777)
        self.file("open/f", 0o666, b"abc")
        self.assertEqual(self.c.download("RETR open/f", self.c.pasv()), (226, b"abc"))
        self.assertEqual(self.c.upload("STOR open/new", self.c.pasv(), b"x"), 226)
        self.expect("DELE open/f", 250)


class MlstPermTests(Case):
    """The fact "perm" says what the commands do (with the owner nobody and the group of the test account)."""

    port = PORT + 3
    if other_owner() and os.geteuid() != 0 and os.getegid() != 0:
        extra_config = {"USER_NAME_OWNER_0": other_owner()[0], "GROUP_NAME_OWNER_0": grp.getgrgid(os.getegid()).gr_name}
    else:
        extra_config = None

    @classmethod
    def setUpClass(cls):
        if cls.extra_config is None:
            raise unittest.SkipTest("needs a normal account and another one")
        super().setUpClass()

    def test_the_bits_of_the_group_decide(self):
        os.chmod(self.server.home, 0o777)
        for mode, can_read, can_write in ((0o600, 0, 0), (0o640, 1, 0), (0o620, 0, 1), (0o660, 1, 1), (0o606, 0, 0)):
            with self.subTest(mode=oct(mode)):
                self.file("f", mode)
                code, text = self.c.cmd("OPTS MLST perm;")
                self.assertEqual(code, 200, text)
                data = self.c.pasv()
                code, listing = self.c.download("MLSD /", data)
                self.assertEqual(code, 226)
                perm = [l for l in listing.decode().splitlines() if l.endswith(" f")][0].split("perm=")[1].split(";")[0]
                self.assertEqual(("r" in perm, "w" in perm), (bool(can_read), bool(can_write)), perm)
                data = self.c.pasv()
                self.assertEqual(self.c.download("RETR f", data)[0] == 226, bool(can_read))


class NoOwnerTests(Case):
    """Without an owner nothing is checked, as before; the home can not be removed."""

    port = PORT + 1

    def test_everything_works_as_before(self):
        self.directory("d", 0o755)
        self.file("d/f", 0o600)
        self.expect("HASH d/f", 213)
        self.expect("MFMT 20240101000000 d/f", 213)
        self.expect("RNFR d/f", 350)
        self.expect("RNTO d/g", 250)
        self.expect("DELE d/g", 250)
        self.expect("RMD d", 250)

    def test_the_home_is_not_removed(self):
        for path in ("/", ".", "./", "..", "/../..", "//"):
            self.expect(f"RMD {path}", 550)
            self.assertTrue(os.path.isdir(self.server.home), path)
        self.expect("XRMD /", 550)
        self.expect("MKD after", 257)

    def test_the_home_seen_through_a_link_is_not_removed(self):
        os.symlink(self.server.home, self.path("self"))
        self.expect("RMD self", 550)
        self.assertTrue(os.path.isdir(self.server.home))


if __name__ == "__main__":
    unittest.main()
