"""UMASK and UMASK_n: the permissions of new files and directories.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_umask.py -v
Environment overrides: UFTP_BIN, UFTP_UMASK_PORT (default 2457).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_UMASK_PORT", "2457"))
USERS = ("plain", "strict", "open")


class UmaskTests(unittest.TestCase):
    def start(self, process_umask=0o022, **config):
        previous = os.umask(process_umask)                      # the server has the one of this process
        try:
            server = UFTPTestServer(port=PORT, users=[(u, "pw") for u in USERS], max_connections=40, max_per_ip=40, extra_config=config)
            self.addCleanup(server.stop)
            server.start()
        finally:
            os.umask(previous)
        return server

    def client(self, user="plain"):
        c = FtpControl(PORT, user, "pw", timeout=20)
        self.addCleanup(c.close)
        return c

    def mode(self, server, name):
        return oct(os.lstat(os.path.join(server.home, name)).st_mode & 0o7777)

    def make(self, c, name):
        self.assertEqual(c.upload("STOR %s.stor" % name, c.pasv(), b"abc"), 226)
        self.assertEqual(c.upload("APPE %s.appe" % name, c.pasv(), b"abc"), 226)
        self.assertEqual(c.cmd("MKD %s.dir" % name)[0], 257)
        self.assertEqual(c.cmd("XMKD %s.xdir" % name)[0], 257)

    def modes(self, server, name):
        return [self.mode(server, name + end) for end in (".stor", ".appe", ".dir", ".xdir")]

    def test_not_set(self):
        for mask, files, folders in ((0o022, 0o644, 0o755), (0, 0o666, 0o777), (0o077, 0o600, 0o700)):
            server = self.start(mask)
            self.make(self.client(), "a")
            self.assertEqual(self.modes(server, "a"), [oct(files)] * 2 + [oct(folders)] * 2)
            server.stop()

    def test_set(self):
        for process in (0, 0o022, 0o077):                       # whatever the one of the process
            server = self.start(process, UMASK="027", UMASK_1="077", UMASK_2="000")
            for user, files, folders in (("plain", 0o640, 0o750), ("strict", 0o600, 0o700), ("open", 0o666, 0o777)):
                with self.subTest(process=oct(process), user=user):
                    self.make(self.client(user), user)
                    self.assertEqual(self.modes(server, user), [oct(files)] * 2 + [oct(folders)] * 2)
            server.stop()

    def test_only_the_one_of_a_user(self):
        server = self.start(0o022, UMASK_1="077")
        self.make(self.client("plain"), "p")
        self.make(self.client("strict"), "s")
        self.assertEqual(self.mode(server, "p.stor"), "0o644")
        self.assertEqual(self.mode(server, "s.stor"), "0o600")

    def test_a_file_that_exists_keeps_its_permissions(self):
        server = self.start(UMASK="077")
        path = os.path.join(server.home, "f")
        with open(path, "w") as f:
            f.write("0123456789")
        os.chmod(path, 0o664)
        c = self.client()
        self.assertEqual(c.upload("STOR f", c.pasv(), b"0123456789"), 226)
        self.assertEqual(c.upload("APPE f", c.pasv(), b"ab"), 226)
        self.assertEqual(c.cmd("REST 3")[0], 350)
        self.assertEqual(c.upload("STOR f", c.pasv(), b"X"), 226)
        self.assertEqual(self.mode(server, "f"), "0o664")
        with open(path) as f:
            self.assertEqual(f.read(), "012X456789ab")

    def test_contents_and_appends(self):
        server = self.start(UMASK="077")
        c = self.client()
        big = os.urandom(300000)
        self.assertEqual(c.upload("STOR b", c.pasv(), big), 226)
        self.assertEqual(c.upload("APPE n", c.pasv(), b"one"), 226)
        self.assertEqual(c.upload("APPE n", c.pasv(), b"two"), 226)
        self.assertEqual(c.download("RETR b", c.pasv()), (226, big))
        self.assertEqual(c.download("RETR n", c.pasv()), (226, b"onetwo"))
        self.assertEqual(self.mode(server, "n"), "0o600")

    def test_the_group_bit_of_the_directory_above(self):
        server = self.start(UMASK="027")
        os.mkdir(os.path.join(server.home, "shared"))
        os.chmod(os.path.join(server.home, "shared"), 0o2770)
        if self.mode(server, "shared") != "0o2770":
            self.skipTest("no set-group-ID here")
        self.assertEqual(self.client().cmd("MKD shared/in")[0], 257)
        self.assertEqual(self.mode(server, "shared/in"), "0o2750")

    def test_errors(self):
        server = self.start(UMASK="027")
        c = self.client()
        self.assertEqual(c.cmd("MKD d")[0], 257)
        self.assertEqual(c.cmd("MKD d")[0], 550)
        if os.geteuid() != 0:
            os.mkdir(os.path.join(server.home, "ro"), 0o555)
            code, _ = c.cmd("MKD ro/x")
            self.assertEqual(code, 550)

    def test_links(self):
        """A link to a file outside, or to nothing, is refused as always."""
        server = self.start(UMASK="077")
        outside = tempfile.mkdtemp(prefix="uftp-umask-")
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        os.symlink(os.path.join(outside, "new"), os.path.join(server.home, "link"))
        c = self.client()
        code, _ = c.cmd("STOR link")
        self.assertGreaterEqual(code, 400)
        self.assertEqual(os.listdir(outside), [])

    def test_never_more_than_it_should(self):
        """In daemon mode the umask is 0: nobody must find the file with more permissions, not even for a moment."""
        server = self.start(0, UMASK="077")
        seen, stop = set(), threading.Event()

        def watch():
            while not stop.is_set():
                for name in os.listdir(server.home):
                    try:
                        seen.add(os.lstat(os.path.join(server.home, name)).st_mode & 0o777)
                    except OSError:
                        pass

        t = threading.Thread(target=watch)
        t.start()
        c = self.client()
        for i in range(60):
            c.upload("STOR f%d" % i, c.pasv(), b"x")
            c.cmd("MKD d%d" % i)
        stop.set()
        t.join()
        self.assertEqual({m for m in seen if m & 0o077}, set())

    def test_two_at_the_same_time(self):
        server = self.start(0, UMASK_1="077", UMASK_2="000")
        errors = []

        def work(user):
            try:
                c = self.client(user)
                for i in range(40):
                    assert c.upload("STOR %s%d" % (user, i), c.pasv(), b"x") == 226
            except Exception as e:                              # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=work, args=(u,)) for u in USERS]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        for i in range(40):
            self.assertEqual([self.mode(server, u + str(i)) for u in USERS], ["0o666", "0o600", "0o666"])

    def test_a_value_that_is_not_valid_stops_the_server(self):
        for name in ("UMASK", "UMASK_1"):
            for value in ("x", "8", "-1", "0x1f", "1000", "700", "177", "27x"):
                with self.subTest(name=name, value=value):
                    server = UFTPTestServer(port=PORT, users=[(u, "pw") for u in USERS], extra_config={name: value})
                    self.addCleanup(server.stop)
                    self.assertEqual(server.run_until_exit(), 1)
                    self.assertIn(name, server.read_log())
                    server.stop()

    def test_the_hook_has_the_global_one(self):
        work = tempfile.mkdtemp(prefix="uftp-umask-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        hook = os.path.join(work, "hook")
        with open(hook, "w") as f:
            f.write("#!/bin/sh\necho home=%s\n" % work)
        os.chmod(hook, 0o755)
        server = self.start(UMASK="037", AUTH_HOOK=hook)
        self.assertEqual(self.client("other").cmd("MKD made")[0], 257)
        self.assertEqual(oct(os.stat(os.path.join(work, "made")).st_mode & 0o777), "0o740")
        self.assertTrue(server.is_running())


if __name__ == "__main__":
    unittest.main()
