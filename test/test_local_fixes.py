"""REST, read errors of RETR, the TLS handshake that never ends and the days of the log files.

The other parts of that change (checksum cache, --split-users, link in the place of the log) are in test_review_findings.py.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_local_fixes.py -v
Environment overrides: UFTP_BIN, UFTP_LOCAL_FIXES_PORT (default 2355).
"""

import calendar
import datetime
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_LOCAL_FIXES_PORT", "2355"))

PRELOAD = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* UFTP_TEST_DATE: the clock (time()) starts from that moment */
time_t time(time_t *out)
{
    static time_t shift;
    static int ready;
    struct timespec now;

    clock_gettime(CLOCK_REALTIME, &now);
    if (!ready)
    {
        const char *wanted = getenv("UFTP_TEST_DATE");
        shift = wanted != NULL ? (time_t)atoll(wanted) - now.tv_sec : 0;
        ready = 1;
    }
    if (out != NULL)
        *out = now.tv_sec + shift;
    return now.tv_sec + shift;
}

/* UFTP_TEST_FREAD: the third block of a download can not be read */
static int failed;

size_t fread(void *buffer, size_t size, size_t count, FILE *file)
{
    static size_t (*real)(void *, size_t, size_t, FILE *);
    static int blocks;

    if (real == NULL)
        real = (size_t (*)(void *, size_t, size_t, FILE *))dlsym(RTLD_NEXT, "fread");
    if (getenv("UFTP_TEST_FREAD") != NULL && size * count >= 16384 && ++blocks > 2)
    {
        failed = 1;
        errno = EIO;
        return 0;
    }
    return real(buffer, size, count, file);
}

int ferror(FILE *file)
{
    (void)file;
    return failed;
}
"""


def preload_library(directory):
    source, library = os.path.join(directory, "p.c"), os.path.join(directory, "p.so")
    with open(source, "w") as f:
        f.write(PRELOAD)
    subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"], check=True, capture_output=True)
    return library


class PreloadCase(unittest.TestCase):
    def start(self, port, env, **options):
        work = tempfile.mkdtemp(prefix="uftp-local-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        try:
            env = dict(env, LD_PRELOAD=preload_library(work))
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest("no compiler: %s" % e)
        if b"asan" in subprocess.run(["ldd", os.environ.get("UFTP_BIN", os.path.join(os.path.dirname(__file__), "..", "build", "uFTP"))],
                                     capture_output=True).stdout:
            self.skipTest("LD_PRELOAD and AddressSanitizer do not go together")
        server = UFTPTestServer(port=port, extra_env=env, **options)
        self.addCleanup(server.stop)
        return server


class RestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT)
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def open(self):
        """A control connection and the port of its passive connection, not connected yet."""
        c = FtpControl(PORT, self.server.user, self.server.password, timeout=10)
        self.addCleanup(c.close)
        code, text = c.cmd("PASV")
        self.assertEqual(code, 227)
        numbers = [int(n) for n in re.search(r"\(([\d,]+)\)", text).group(1).split(",")]
        return c, numbers[4] * 256 + numbers[5]

    def write(self, name, content):
        with open(os.path.join(self.server.home, name), "wb") as f:
            f.write(content)

    def read(self, name):
        with open(os.path.join(self.server.home, name), "rb") as f:
            return f.read()

    def test_a_refused_command_does_not_change_the_offset_of_an_upload(self):
        for second in ("STOR f", "RETR f", "APPE f"):
            self.write("f", b"0123456789")
            c, port = self.open()
            self.assertEqual(c.cmd("REST 5")[0], 350)
            self.assertEqual(c.cmd("STOR f")[0], 150)
            self.assertEqual(c.cmd(second)[0], 425)
            with socket.create_connection((HOST, port), timeout=5) as data:
                data.sendall(b"ABC")
            self.assertEqual(c.read_reply()[0], 226)
            self.assertEqual(self.read("f"), b"01234ABC89", second)

    def test_the_rest_of_the_refused_command_is_not_kept(self):
        self.write("f", b"0123456789")
        c, port = self.open()
        self.assertEqual(c.cmd("RETR f")[0], 150)
        self.assertEqual(c.cmd("REST 7")[0], 350)
        self.assertEqual(c.cmd("RETR f")[0], 425)
        with socket.create_connection((HOST, port), timeout=5) as data:
            self.assertEqual(data.recv(100), b"0123456789")
        self.assertEqual(c.read_reply()[0], 226)
        self.assertEqual(c.download("RETR f", c.pasv()), (226, b"0123456789"))

    def test_rest_works_as_always(self):
        self.write("f", b"0123456789")
        c = FtpControl(PORT, self.server.user, self.server.password, timeout=10)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("REST 4")[0], 350)
        self.assertEqual(c.download("RETR f", c.pasv()), (226, b"456789"))
        self.assertEqual(c.download("RETR f", c.pasv()), (226, b"0123456789"))


class ReadErrorTests(PreloadCase):
    def check(self, env, code):
        server = self.start(PORT + 1, env, extra_config={"MAX_DOWNLOAD_SPEED": 900000})      # with a limit the file is read with fread()
        server.start()
        with open(os.path.join(server.home, "f"), "wb") as f:
            f.write(b"x" * 2000000)
        c = FtpControl(PORT + 1, server.user, server.password, timeout=10)
        self.addCleanup(c.close)
        got, content = c.download("RETR f", c.pasv())
        self.assertEqual(got, code)
        self.assertEqual(c.cmd("NOOP")[0], 200)
        return content

    def test_a_file_that_can_not_be_read_to_the_end(self):
        self.assertLess(len(self.check({"UFTP_TEST_FREAD": "1"}, 426)), 2000000)

    def test_a_file_that_can_be_read(self):
        self.assertEqual(len(self.check({}, 226)), 2000000)


class LogDaysTests(PreloadCase):
    def kept(self, today, keep, names):
        moment = calendar.timegm(datetime.datetime.combine(today, datetime.time(12)).timetuple())
        server = self.start(PORT + 2, {"UFTP_TEST_DATE": str(moment), "TZ": "UTC"}, extra_config={"MAXIMUM_LOG_FILES": keep})
        server._spawn()                                     # the log folder exists now: the files of the past are made at once
        folder = os.path.join(server.workdir, "log")
        server.process.terminate()
        server.process.wait(5)
        for name in names:
            open(os.path.join(folder, name), "w").close()
        process = subprocess.Popen([server.binary], cwd=server.workdir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env=dict(os.environ, **server.extra_env))
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, PORT + 2), timeout=1) as s:
                        s.recv(100)
                    break
                except OSError:
                    time.sleep(0.1)
            time.sleep(0.7)
        finally:
            process.terminate()
            process.wait(10)
        return {n for n in names if os.path.exists(os.path.join(folder, n))}

    def check(self, today, keep):
        days = [today - datetime.timedelta(i) for i in range(1, keep + 12)]
        names = {"uftpLog_" + d.isoformat(): (today - d).days for d in days}
        expected = {n for n, age in names.items() if age <= keep}
        self.assertEqual(self.kept(today, keep, list(names)), expected, "today %s, %d days" % (today, keep))

    def test_the_end_of_february(self):
        self.check(datetime.date(2026, 3, 1), 2)

    def test_the_end_of_a_leap_february(self):
        self.check(datetime.date(2028, 3, 1), 3)

    def test_the_end_of_the_year(self):
        self.check(datetime.date(2026, 1, 1), 3)

    def test_the_middle_of_a_month(self):
        self.check(datetime.date(2026, 7, 20), 5)

    def test_files_that_are_not_of_a_day_stay(self):
        names = ["uftpLog_not-a-date", "uftpLog_2020-13-45", "something", "uftpLog_2020-01-0x"]
        self.assertEqual(self.kept(datetime.date(2026, 7, 20), 2, names), set(names))


class TlsHandshakeTests(unittest.TestCase):
    def test_a_handshake_that_never_ends(self):
        server = UFTPTestServer(port=PORT + 3, extra_config={"LOGIN_TIMEOUT": 0, "IDLE_MAX_TIMEOUT": 0})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(PORT + 3, login=False, timeout=60)
        self.addCleanup(c.close)
        if c.cmd("AUTH TLS")[0] != 234:
            self.skipTest("no TLS in this build")
        c.sock.sendall(b"\x16\x03\x01\x02\x00\x01")        # the beginning of a ClientHello, and nothing else
        start = time.monotonic()
        try:
            self.assertEqual(c.sock.recv(100), b"")
        except ConnectionResetError:
            pass
        self.assertTrue(28 <= time.monotonic() - start <= 45)


if __name__ == "__main__":
    unittest.main()
