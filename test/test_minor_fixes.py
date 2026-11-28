"""Log that can not be written, command line, configuration file that can not be read.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_minor_fixes.py -v
Environment overrides: UFTP_BIN, UFTP_MINOR_PORT (default 2390).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_MINOR_PORT", "2390"))

PRELOAD = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <unistd.h>
ssize_t writev(int fd, const struct iovec *v, int n)
{
    static ssize_t (*real)(int, const struct iovec *, int);
    if (real == NULL)
        real = (ssize_t (*)(int, const struct iovec *, int))dlsym(RTLD_NEXT, "writev");
    if (getenv("UFTP_TEST_FULL") != NULL && access(getenv("UFTP_TEST_FULL"), F_OK) == 0)
    {
        errno = ENOSPC;
        return -1;
    }
    return real(fd, v, n);
}
"""


class LogTests(unittest.TestCase):
    def test_a_log_that_can_not_be_written(self):
        work = tempfile.mkdtemp(prefix="uftp-minor-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        source, library, full = (os.path.join(work, n) for n in ("p.c", "p.so", "full"))
        with open(source, "w") as f:
            f.write(PRELOAD)
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest("no compiler: %s" % e)
        if b"asan" in subprocess.run(["ldd", DEFAULT_BIN], capture_output=True).stdout:
            self.skipTest("LD_PRELOAD and AddressSanitizer do not go together")
        server = UFTPTestServer(port=PORT, extra_config={"MAXIMUM_LOG_FILES": 2}, extra_env={"LD_PRELOAD": library, "UFTP_TEST_FULL": full})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(PORT, server.user, server.password)
        self.addCleanup(c.close)
        time.sleep(0.3)
        open(full, "w").close()
        for i in range(5):
            self.assertEqual(c.cmd("MKD lost%d" % i)[0], 257)
        time.sleep(0.4)
        self.assertNotIn("lost3", server.log_folder_text())
        self.assertEqual(server.read_log().count("can not be written"), 1, server.read_log())      # said once
        self.assertIn("No space left", server.read_log())
        os.remove(full)
        self.assertEqual(c.cmd("MKD kept")[0], 257)
        time.sleep(0.4)
        log = server.log_folder_text()
        self.assertIn("kept", log)
        self.assertRegex(log, r"5 log lines could not be written")
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_every_line_is_whole_with_many_clients(self):
        server = UFTPTestServer(port=PORT, extra_config={"MAXIMUM_LOG_FILES": 2})
        self.addCleanup(server.stop)
        server.start()

        def work(n):
            c = FtpControl(PORT, server.user, server.password)
            for i in range(30):
                c.cmd("MKD d%d_%d" % (n, i))
            c.close()

        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        time.sleep(0.5)
        lines = server.log_folder_text().splitlines()
        self.assertEqual(sum(" MKD " in l for l in lines), 240)
        self.assertTrue(all(re.match(r"\d{4}-\d\d-\d\d_\d\d:\d\d:\d\d: \[", l) for l in lines), [l for l in lines if not l.startswith("20")][:3])


class CommandLineTests(unittest.TestCase):
    def run_it(self, *arguments):
        work = tempfile.mkdtemp(prefix="uftp-minor-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        return subprocess.run([os.path.abspath(DEFAULT_BIN), *arguments], cwd=work, capture_output=True, text=True, timeout=10)

    def test_version_and_help(self):
        result = self.run_it("--version")
        self.assertEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r"^uFTP v\d+\.\d+\.\d+")
        for option in ("--help", "-h"):
            result = self.run_it(option)
            self.assertEqual(result.returncode, 0)
            for text in ("--split-users", "--hash-password", "--version", "uftpd.cfg"):
                self.assertIn(text, result.stdout)

    def test_an_option_that_is_not_known(self):
        server = UFTPTestServer(port=PORT)
        self.addCleanup(server.stop)
        real = subprocess.Popen

        def popen(command, *args, **options):
            return real(command + ["--what", "x"] if command == [server.binary] else command, *args, **options)

        subprocess.Popen = popen
        try:
            server.start()                                      # it starts, as always
        finally:
            subprocess.Popen = real
        self.assertIn("--what", server.read_log())


class ConfigurationTests(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "root can read everything")
    def test_a_users_file_that_can_not_be_read(self):
        work = tempfile.mkdtemp(prefix="uftp-minor-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        path = os.path.join(work, "users.cfg")
        with open(path, "w") as f:
            f.write("USER_0 = u\nPASSWORD_0 = p\nHOME_0 = /tmp/\n")
        os.chmod(path, 0)
        server = UFTPTestServer(port=PORT, extra_config={"USERS_FILE": path})
        self.addCleanup(server.stop)
        self.assertNotEqual(server.run_until_exit(5), 0)
        self.assertIn("USERS_FILE", server.read_log())


if __name__ == "__main__":
    unittest.main()
