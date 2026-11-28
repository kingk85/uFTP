"""HASH, XCRC, XMD5, XSHA1, XSHA256 and MFMT.

  HASH <path>          213 <algorithm> 0-<last byte> <hash in lowercase> <path>   (draft-bryan-ftpext-hash). OPTS HASH [name] shows or changes the algorithm
                       of the connection (SHA-256 at the start, SHA-1 and MD5 too), FEAT marks it with *.
  XCRC XMD5 XSHA1 XSHA256 <path>   250 <hash>   (the commands older clients use)
  MFMT <YYYYMMDDHHMMSS[.sss]> <path>   sets the modification time (UTC); 213 Modify=<time>; <path>
  HASH_MAX_SIZE_MB     the biggest file the checksum commands work on (default 256, they run in the control thread); 0 = the commands are off
  Permissions: the checksum commands need `download`, MFMT needs `overwrite`.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_checksums.py -v
Environment overrides:  UFTP_BIN, UFTP_CHECKSUM_PORT (default 2192)
"""
import hashlib
import os
import re
import sys
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory  # noqa: E402

PORT = int(os.environ.get("UFTP_CHECKSUM_PORT", "2192"))
DATA = bytes(range(256)) * 1000 + b"end"          # 256003 bytes


def body(reply):
    """The text of a reply without the code: ('250 abc' -> 'abc')."""
    return reply[1].split(" ", 1)[1].strip() if " " in reply[1] else reply[1].strip()


def digest(name, data):
    if name == "CRC32":
        return "%08x" % zlib.crc32(data)
    return hashlib.new(name.replace("-", "").lower(), data).hexdigest()


class Base(unittest.TestCase):
    config = {"MAXIMUM_LOG_FILES": 1}
    users = [("user", "pw"), ("viewer", "pw"), ("writer", "pw")]
    port = PORT

    @classmethod
    def setUpClass(cls):
        extra = dict(cls.config)
        extra.update({"PERMISSIONS_1": "list,download", "PERMISSIONS_2": "list,overwrite"})
        cls.server = UFTPTestServer(port=cls.port, idle_timeout=60, users=cls.users, extra_config=extra)
        try:
            cls.server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        empty_directory(self.server.home)
        self.write("data.bin", DATA)
        self.write("empty.txt", b"")
        self.write("with space.txt", b"spaces")
        os.mkdir(self.path("folder"))
        os.chmod(self.path("folder"), 0o777)

    def path(self, name):
        return os.path.join(self.server.home, name)

    def write(self, name, content):
        with open(self.path(name), "wb") as f:
            f.write(content)
        os.chmod(self.path(name), 0o666)

    def login(self, user="user"):
        c = FtpControl(self.port, user, "pw")
        self.addCleanup(c.close)
        return c


class ChecksumTests(Base):

    def test_feat_lists_the_commands_and_marks_the_algorithm(self):
        text = self.login().cmd("FEAT")[1]
        self.assertIn(" HASH SHA-256*;SHA-1;MD5", text)
        for name in ("XCRC", "XMD5", "XSHA1", "XSHA256", "MFMT"):
            self.assertRegex(text, rf"(?m)^ {name}\s*$")

    def test_hash_is_sha256_by_default_with_the_range_and_the_path(self):
        reply = self.login().cmd("HASH data.bin")
        self.assertEqual(reply[0], 213, reply)
        self.assertEqual(body(reply), f"SHA-256 0-{len(DATA) - 1} {digest('SHA-256', DATA)} data.bin")

    def test_opts_hash_changes_the_algorithm_of_the_connection(self):
        c = self.login()
        self.assertEqual(body(c.cmd("OPTS HASH")), "SHA-256")
        self.assertEqual(c.cmd("OPTS HASH sha-1")[0], 200)                    # not case sensitive
        self.assertEqual(body(c.cmd("HASH data.bin")), f"SHA-1 0-{len(DATA) - 1} {digest('SHA-1', DATA)} data.bin")
        self.assertIn(" HASH SHA-256;SHA-1*;MD5", c.cmd("FEAT")[1])
        self.assertEqual(c.cmd("OPTS HASH MD5")[0], 200)
        self.assertEqual(body(c.cmd("HASH data.bin")), f"MD5 0-{len(DATA) - 1} {digest('MD5', DATA)} data.bin")
        self.assertEqual(c.cmd("OPTS HASH SHA-512")[0], 501)                  # unknown: the choice stays
        self.assertEqual(body(c.cmd("OPTS HASH")), "MD5")
        self.assertEqual(body(self.login().cmd("HASH data.bin")).split()[0], "SHA-256")    # another connection: not changed

    def test_the_x_commands(self):
        c = self.login()
        for command, name in (("XCRC", "CRC32"), ("XMD5", "MD5"), ("XSHA1", "SHA-1"), ("XSHA256", "SHA-256")):
            reply = c.cmd(f"{command} data.bin")
            self.assertEqual((reply[0], body(reply)), (250, digest(name, DATA)), command)

    def test_an_empty_file(self):
        c = self.login()
        self.assertEqual(body(c.cmd("XSHA256 empty.txt")), hashlib.sha256(b"").hexdigest())
        self.assertEqual(body(c.cmd("XCRC empty.txt")), "00000000")
        self.assertEqual(c.cmd("HASH empty.txt")[0], 213)

    def test_a_path_with_spaces(self):
        reply = self.login().cmd("HASH with space.txt")
        self.assertEqual(reply[0], 213, reply)
        text = body(reply)
        self.assertTrue(text.endswith(f"{digest('SHA-256', b'spaces')} with space.txt"), text)

    def test_what_is_not_a_file_that_can_be_read(self):
        c = self.login()
        for line in ("HASH folder", "HASH no-such-file", "XMD5 folder", "XCRC missing.bin", "HASH ../../etc/passwd", "XSHA1 /etc/passwd"):
            code, text = c.cmd(line)
            self.assertEqual(code, 550, f"{line} -> {text}")
        self.assertEqual(c.cmd("HASH")[0], 501)
        self.assertEqual(c.cmd("XMD5")[0], 501)

    def test_a_changed_file_gives_the_new_checksum(self):
        c = self.login()
        first = body(c.cmd("XSHA256 data.bin"))
        self.assertEqual(body(c.cmd("XSHA256 data.bin")), first)          # from the cache, the same
        changed = bytearray(DATA)
        changed[100] ^= 0xFF                                                   # the same size, other content
        self.write("data.bin", bytes(changed))
        os.utime(self.path("data.bin"), (time.time() + 5, time.time() + 5))    # and a new date
        second = body(c.cmd("XSHA256 data.bin"))
        self.assertEqual(second, digest("SHA-256", bytes(changed)))
        self.assertNotEqual(first, second)

    def test_not_logged_in(self):
        c = FtpControl(self.port, login=False)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("HASH data.bin")[0], 530)

    def test_a_file_a_bit_longer_than_one_block_of_the_algorithm(self):
        c = self.login()
        for size in (55, 56, 57, 63, 64, 65, 119, 120, 128):
            data = bytes((i * 7) & 0xFF for i in range(size))
            self.write("edge.bin", data)
            os.utime(self.path("edge.bin"), (1000000 + size, 1000000 + size))
            for command, name in (("XCRC", "CRC32"), ("XMD5", "MD5"), ("XSHA1", "SHA-1"), ("XSHA256", "SHA-256")):
                self.assertEqual(body(c.cmd(f"{command} edge.bin")), digest(name, data), f"{command} {size}")


class PermissionTests(Base):

    def test_download_is_needed_for_a_checksum(self):
        c = self.login("writer")                       # list, overwrite
        for line in ("HASH data.bin", "XMD5 data.bin"):
            code, text = c.cmd(line)
            self.assertEqual(code, 550, text)
            self.assertIn("Permission denied", text)
        self.assertEqual(self.login("viewer").cmd("HASH data.bin")[0], 213)     # list, download

    def test_overwrite_is_needed_for_mfmt(self):
        code, text = self.login("viewer").cmd("MFMT 20200101000000 data.bin")
        self.assertEqual(code, 550, text)
        self.assertIn("Permission denied", text)
        self.assertEqual(self.login("writer").cmd("MFMT 20200101000000 data.bin")[0], 213)


class MfmtTests(Base):

    def test_it_sets_the_date_and_mdtm_agrees(self):
        c = self.login()
        code, text = c.cmd("MFMT 20200229123045 data.bin")
        self.assertEqual((code, body((code, text))), (213, "Modify=20200229123045; data.bin"))
        self.assertEqual(int(os.stat(self.path("data.bin")).st_mtime), 1582979445)        # 2020-02-29 12:30:45 UTC
        self.assertEqual(body(c.cmd("MDTM data.bin")), "20200229123045")

    def test_the_content_and_the_other_files_are_not_touched(self):
        c = self.login()
        before = os.stat(self.path("with space.txt")).st_mtime
        self.assertEqual(c.cmd("MFMT 20200101000000 data.bin")[0], 213)
        self.assertEqual(open(self.path("data.bin"), "rb").read(), DATA)
        self.assertEqual(os.stat(self.path("with space.txt")).st_mtime, before)

    def test_a_fraction_of_a_second_and_a_path_with_spaces(self):
        c = self.login()
        code, text = c.cmd("MFMT 20210304050607.123 with space.txt")
        self.assertEqual((code, body((code, text))), (213, "Modify=20210304050607; with space.txt"))
        self.assertEqual(body(c.cmd("MDTM with space.txt")), "20210304050607")

    def test_the_checksum_cache_does_not_hide_a_new_date(self):
        c = self.login()
        c.cmd("XCRC data.bin")
        self.assertEqual(c.cmd("MFMT 20190101000000 data.bin")[0], 213)
        self.assertEqual(body(c.cmd("XCRC data.bin")), digest("CRC32", DATA))

    def test_what_it_refuses(self):
        c = self.login()
        for line, code in (("MFMT 20200101000000 folder", 550), ("MFMT 20200101000000 missing", 550), ("MFMT 20200101000000 ../../etc/passwd", 550),
                           ("MFMT 2020010100 data.bin", 501), ("MFMT abc data.bin", 501), ("MFMT 20201301000000 data.bin", 501),
                           ("MFMT 20200101000000", 501), ("MFMT", 501), ("MFMT data.bin 20200101000000", 501)):
            got = c.cmd(line)
            self.assertEqual(got[0], code, f"{line} -> {got}")

    def test_not_logged_in(self):
        c = FtpControl(self.port, login=False)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("MFMT 20200101000000 data.bin")[0], 530)


class LimitTests(Base):
    config = {"MAXIMUM_LOG_FILES": 1, "HASH_MAX_SIZE_MB": 1}
    port = PORT + 1

    def test_a_bigger_file_is_refused_a_smaller_one_works(self):
        self.write("big.bin", b"x" * (1024 * 1024 + 1))
        self.write("limit.bin", b"y" * (1024 * 1024))
        c = self.login()
        code, text = c.cmd("HASH big.bin")
        self.assertEqual(code, 552, text)
        self.assertIn("1 MB", text)
        self.assertEqual(c.cmd("XMD5 big.bin")[0], 552)
        self.assertEqual(body(c.cmd("XMD5 limit.bin")), digest("MD5", b"y" * 1024 * 1024))
        self.assertEqual(c.cmd("HASH data.bin")[0], 213)


class OffTests(Base):
    config = {"MAXIMUM_LOG_FILES": 1, "HASH_MAX_SIZE_MB": 0}
    port = PORT + 2

    def test_the_commands_are_off_and_not_announced(self):
        c = self.login()
        text = c.cmd("FEAT")[1]
        for name in ("HASH", "XCRC", "XMD5", "XSHA1", "XSHA256"):
            self.assertNotRegex(text, rf"(?m)^ {name}\b")
        self.assertIn(" MFMT", text)                  # MFMT has nothing to do with the checksums
        for line in ("HASH data.bin", "XCRC data.bin", "XMD5 data.bin", "XSHA1 data.bin", "XSHA256 data.bin", "OPTS HASH SHA-1"):
            self.assertIn(c.cmd(line)[0], (502, 501), line)
        self.assertEqual(c.cmd("HASH data.bin")[0], 502)


if __name__ == "__main__":
    unittest.main()
