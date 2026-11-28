"""Speed limits: MAX_DOWNLOAD_SPEED, MAX_UPLOAD_SPEED (all users) and MAX_DOWNLOAD_SPEED_n, MAX_UPLOAD_SPEED_n (one user).

  The value is in KB/s (1 KB = 1024 bytes) and holds for ALL the connections of the user together: two downloads of the same user share it, two users do not.
  The value of a user wins over the global one, 0 means no limit (also to free one user from a global limit). Not set at all = no limit, and the download
  keeps using sendfile() at full speed. Not a whole number, or negative: the server does not start.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_speed_limits.py -v
Environment overrides:  UFTP_BIN, UFTP_SPEED_PORT (default 2196)
"""
import os
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, empty_directory  # noqa: E402

PORT = int(os.environ.get("UFTP_SPEED_PORT", "2196"))
KB = 1024
USERS = ["fast", "plain", "slow", "other", "plain2"]
CONFIG = {
    "MAX_DOWNLOAD_SPEED": 200, "MAX_UPLOAD_SPEED": 200,        # for everybody...
    "MAX_DOWNLOAD_SPEED_0": 0, "MAX_UPLOAD_SPEED_0": 0,        # ...but fast
    "MAX_DOWNLOAD_SPEED_2": 100, "MAX_UPLOAD_SPEED_2": 100,    # slow: its own, lower
    "MAXIMUM_LOG_FILES": 1,
}


def payload(size):
    return bytes((i * 31 + 7) & 0xFF for i in range(size))


class SpeedTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT, idle_timeout=60, users=[(name, "pw") for name in USERS], extra_config=CONFIG)
        try:
            cls.server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        empty_directory(self.server.home)

    def login(self, user):
        c = FtpControl(PORT, user, "pw", timeout=30)
        self.addCleanup(c.close)
        return c

    def put_file(self, name, content):
        path = os.path.join(self.server.home, name)
        with open(path, "wb") as f:
            f.write(content)
        os.chmod(path, 0o666)

    def timed_download(self, user, name, expected):
        c = self.login(user)
        data = c.pasv()
        start = time.monotonic()
        code, got = c.download(f"RETR {name}", data)
        elapsed = time.monotonic() - start
        self.assertEqual(code, 226)
        self.assertEqual(got, expected)                  # the content is whole and in order
        return elapsed

    def timed_upload(self, user, name, content):
        c = self.login(user)
        data = c.pasv()
        start = time.monotonic()
        code = c.upload(f"STOR {name}", data, content)
        elapsed = time.monotonic() - start
        self.assertEqual(code, 226)
        with open(os.path.join(self.server.home, name), "rb") as f:
            self.assertEqual(f.read(), content)
        return elapsed

    def in_parallel(self, jobs):
        """Runs the functions at the same time: the time of all, the results."""
        results, errors = [None] * len(jobs), []

        def run(i):
            try:
                results[i] = jobs[i]()
            except BaseException as e:      # noqa: BLE001 - the error goes back to the test
                errors.append(e)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(len(jobs))]
        start = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors:
            raise errors[0]
        return time.monotonic() - start, results

    # ---- download --------------------------------------------------------------------------
    def test_a_user_with_no_limit_of_its_own_gets_the_global_one(self):
        content = payload(400 * KB)
        self.put_file("a.bin", content)
        elapsed = self.timed_download("plain", "a.bin", content)       # 400 KB at 200 KB/s: about 2 s
        self.assertGreater(elapsed, 1.5)
        self.assertLess(elapsed, 4.5)

    def test_the_limit_of_a_user_wins_over_the_global_one(self):
        content = payload(200 * KB)
        self.put_file("a.bin", content)
        elapsed = self.timed_download("slow", "a.bin", content)        # 200 KB at 100 KB/s: about 2 s (at the global 200 it would be 1 s)
        self.assertGreater(elapsed, 1.5)
        self.assertLess(elapsed, 4.5)

    def test_zero_frees_a_user_from_the_global_limit(self):
        content = payload(2000 * KB)
        self.put_file("a.bin", content)
        elapsed = self.timed_download("fast", "a.bin", content)        # 2 MB: at the global limit it would take 10 s
        self.assertLess(elapsed, 2.0)

    def test_the_connections_of_a_user_share_the_limit(self):
        content = payload(300 * KB)
        self.put_file("a.bin", content)
        elapsed, _ = self.in_parallel([lambda: self.timed_download("plain", "a.bin", content)] * 2)
        # 600 KB at 200 KB/s together: about 3 s. With a limit for each connection it would be 1.5 s.
        self.assertGreater(elapsed, 2.3)
        self.assertLess(elapsed, 6.0)

    def test_two_users_do_not_share_a_limit(self):
        content = payload(200 * KB)
        self.put_file("a.bin", content)
        elapsed, _ = self.in_parallel([lambda: self.timed_download("plain", "a.bin", content),
                                       lambda: self.timed_download("plain2", "a.bin", content)])
        # each 200 KB at 200 KB/s: about 1 s, together; if they shared it, 2 s
        self.assertLess(elapsed, 1.8)

    def test_a_download_with_rest_is_limited_and_correct(self):
        content = payload(300 * KB)
        self.put_file("a.bin", content)
        c = self.login("plain")
        self.assertEqual(c.cmd(f"REST {100 * KB}")[0], 350)
        data = c.pasv()
        c.cmd(f"REST {100 * KB}")
        start = time.monotonic()
        code, got = c.download("RETR a.bin", data)
        elapsed = time.monotonic() - start
        self.assertEqual((code, got), (226, content[100 * KB:]))
        self.assertGreater(elapsed, 0.7)                                # 200 KB at 200 KB/s

    # ---- upload ----------------------------------------------------------------------------
    def test_an_upload_is_limited_and_whole(self):
        elapsed = self.timed_upload("plain", "up.bin", payload(400 * KB))
        self.assertGreater(elapsed, 1.5)
        self.assertLess(elapsed, 4.5)

    def test_the_upload_limit_of_a_user_wins(self):
        elapsed = self.timed_upload("slow", "up.bin", payload(200 * KB))
        self.assertGreater(elapsed, 1.5)

    def test_an_upload_with_zero_is_not_limited(self):
        elapsed = self.timed_upload("fast", "up.bin", payload(2000 * KB))
        self.assertLess(elapsed, 2.0)

    def test_the_uploads_of_a_user_share_the_limit(self):
        content = payload(300 * KB)
        elapsed, _ = self.in_parallel([lambda: self.timed_upload("plain", "u1.bin", content), lambda: self.timed_upload("plain", "u2.bin", content)])
        self.assertGreater(elapsed, 2.3)

    def test_download_and_upload_have_their_own_limit(self):
        content = payload(200 * KB)
        self.put_file("a.bin", content)
        elapsed, _ = self.in_parallel([lambda: self.timed_download("plain", "a.bin", content), lambda: self.timed_upload("plain", "u.bin", content)])
        self.assertLess(elapsed, 1.8)                                    # 1 s each, at the same time: they do not take turns

    def test_a_cancelled_limited_transfer_does_not_block_the_next(self):
        content = payload(2000 * KB)
        self.put_file("a.bin", content)
        c = self.login("plain")
        data = c.pasv()
        c.send("RETR a.bin")
        self.assertEqual(c.read_reply()[0], 150)
        data.recv(10000)
        data.close()                                                     # the client goes away: the transfer must end, not wait for its turns
        c.read_reply()
        content2 = payload(50 * KB)
        self.put_file("b.bin", content2)
        self.assertLess(self.timed_download("plain", "b.bin", content2), 2.5)


class UnlimitedTests(unittest.TestCase):
    """Nothing set: nothing changes (the sendfile() path and the speed it gives)."""

    def test_no_limit_is_fast(self):
        server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1})
        self.addCleanup(server.stop)
        try:
            server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))
        content = payload(8000 * KB)
        path = os.path.join(server.home, "a.bin")
        with open(path, "wb") as f:
            f.write(content)
        c = FtpControl(PORT + 1, server.user, server.password, timeout=30)
        self.addCleanup(c.close)
        start = time.monotonic()
        code, got = c.download("RETR a.bin", c.pasv())
        self.assertEqual((code, got == content), (226, True))
        self.assertLess(time.monotonic() - start, 1.5)


class InvalidValueTests(unittest.TestCase):

    def stops(self, **config):
        server = UFTPTestServer(port=PORT + 2, idle_timeout=60, extra_config=dict({"MAXIMUM_LOG_FILES": 1}, **config))
        self.addCleanup(server.stop)
        try:
            status = server.run_until_exit(timeout=4)
        except subprocess.TimeoutExpired:
            self.fail(f"the server started with {config}")
        self.assertNotEqual(status, 0)
        return server.read_log() + server.log_folder_text()

    def test_values_that_are_not_a_speed_stop_the_server(self):
        for key, value in (("MAX_DOWNLOAD_SPEED", "fast"), ("MAX_UPLOAD_SPEED", "-5"), ("MAX_DOWNLOAD_SPEED_0", "10x"), ("MAX_UPLOAD_SPEED_0", "-1"),
                           ("MAX_DOWNLOAD_SPEED", "1.5")):
            self.stops(**{key: value})


if __name__ == "__main__":
    unittest.main()
