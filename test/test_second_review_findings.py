"""Regression tests for the second review of the code before 4.4.1:

  * a change of the clock of the system stops the server (the watchdog), closes the
    clients that are idle, and makes the block of an address longer;
  * BLOCK_USER_n is read up to the first number that is missing;
  * an option about permissions, access or TLS that is empty, or without '=', is
    ignored without a word;
  * STOR and APPE into a FIFO never end;
  * the TLS error of a client closes another one;
  * ABOR with no transfer answers 426 and 226 (RFC 959: 226);
  * uftpctl and --split-users replace a link to the configuration with a file;
  * LIST, NLST and STAT do not know more than one group of options.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_second_review_findings.py -v
Environment overrides: UFTP_BIN, UFTP_SECOND_REVIEW_PORT (default 2525).
"""

import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_SECOND_REVIEW_PORT", "2525"))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The clock of the system and the one that only goes on, each with its own shift (seconds, in the file of UFTP_TEST_CLOCK).
# sleep() is 50 times shorter: the watchdog looks at the time every 5 seconds.
CLOCK = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
static long shift(int monotonic)
{
    char text[64] = "";
    long real = 0, other = 0;
    int fd = open(getenv("UFTP_TEST_CLOCK"), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    if (read(fd, text, sizeof(text) - 1) > 0)
        sscanf(text, "%ld %ld", &real, &other);
    close(fd);
    return monotonic ? other : real;
}
int clock_gettime(clockid_t clock, struct timespec *now)
{
    static int (*original)(clockid_t, struct timespec *);
    if (original == NULL)
        original = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
    int result = original(clock, now);
    if (clock == CLOCK_REALTIME || clock == CLOCK_MONOTONIC)
        now->tv_sec += shift(clock == CLOCK_MONOTONIC);
    return result;
}
time_t time(time_t *out)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    if (out != NULL)
        *out = now.tv_sec;
    return now.tv_sec;
}
unsigned int sleep(unsigned int seconds)
{
    usleep(seconds * 20000);
    return 0;
}
"""


class Case(unittest.TestCase):
    def start(self, **options):
        server = UFTPTestServer(port=PORT, **options)
        self.addCleanup(server.stop)
        try:
            server.start()
        except FileNotFoundError as e:
            self.skipTest(str(e))
        return server

    def client(self, server, **options):
        c = FtpControl(PORT, server.user, server.password, **options)
        self.addCleanup(c.close)
        return c


class ClockTests(Case):
    @classmethod
    def setUpClass(cls):
        linked = subprocess.run(["ldd", DEFAULT_BIN], capture_output=True).stdout
        if b"asan" in linked or b"tsan" in linked:
            raise unittest.SkipTest("LD_PRELOAD and the sanitizers do not go together")
        cls.work = tempfile.mkdtemp(prefix="uftp-clock-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        source, cls.library = os.path.join(cls.work, "p.c"), os.path.join(cls.work, "p.so")
        with open(source, "w") as f:
            f.write(CLOCK)
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", cls.library, source, "-ldl"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise unittest.SkipTest("no compiler: %s" % e)

    def shift(self, real, monotonic=0):
        with open(self.clock + ".new", "w") as f:
            f.write("%d %d\n" % (real, monotonic))
        os.rename(self.clock + ".new", self.clock)

    def clock_server(self, **config):
        self.clock = os.path.join(self.work, self.id().rsplit(".", 1)[1])
        self.shift(0)
        return self.start(extra_env={"LD_PRELOAD": self.library, "UFTP_TEST_CLOCK": self.clock},
                          extra_config=dict({"MAXIMUM_LOG_FILES": 2}, **config))

    def login(self, server, password):
        c = FtpControl(PORT, login=False)
        try:
            c.cmd("USER " + server.user)
            return c.cmd("PASS " + password)[0]
        finally:
            c.close()

    def test_a_clock_that_moves_does_not_stop_the_server(self):
        server = self.clock_server()
        c = self.client(server)
        for real in (3600, 90, -3600, 86400):
            self.shift(real)
            time.sleep(0.6)                 # the watchdog looks every 0.1 s
            self.assertTrue(server.is_running(), server.log_folder_text()[-500:])
        self.assertEqual(c.cmd("NOOP")[0], 200)     # nor is a client taken for idle (IDLE_MAX_TIMEOUT 60)
        time.sleep(1.2)
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_the_watchdog_still_works(self):
        """The time of the watchdog goes on and the control loop does not turn: it waits 10 seconds with nobody connected."""
        server = self.clock_server()
        time.sleep(0.5)
        self.shift(0, 100)
        self.assertEqual(server.process.wait(5), 98)

    def test_the_block_of_an_address_lasts_five_minutes(self):
        """The clock goes back one hour: the address was blocked for one hour and five minutes."""
        server = self.clock_server(MAX_CONNECTION_TRY_PER_IP=2, IDLE_MAX_TIMEOUT=0)
        self.assertEqual([self.login(server, "wrong") for _ in range(2)], [530, 530])
        self.assertEqual(self.login(server, server.password), 530)
        self.shift(-3600)
        self.assertEqual(self.login(server, server.password), 530)
        for passed in range(50, 301, 50):           # in steps: 60 seconds at once are for the watchdog
            self.shift(-3600, passed)
            self.login(server, server.password)
            time.sleep(0.15)
        self.shift(-3600, 302)
        self.assertEqual(self.login(server, server.password), 230)

    def test_the_repeated_lines_of_the_log_come_back(self):
        """The clock goes back: a line repeated was left out until the clock had come again to where it was."""
        server = self.clock_server()
        c = self.client(server)
        for _ in range(3):
            c.cmd("STAT missing")
        self.shift(-3600)
        c.cmd("STAT missing")
        self.shift(-3600, 20)
        c.cmd("STAT missing")
        time.sleep(0.5)
        lines = [x for x in server.log_folder_text().splitlines() if "STAT wrong path" in x]
        self.assertTrue(any("more times" in x for x in lines), lines)


class BlockedUsersTests(Case):
    def blocked(self, **config):
        server = self.start(extra_config=config)
        answers = []
        for user, password in server.users:
            c = FtpControl(PORT, login=False)
            c.cmd("USER " + user)
            answers.append(c.cmd("PASS " + password)[0])
            c.close()
        return answers

    def test_the_first_number_is_not_zero(self):
        self.assertEqual(self.blocked(BLOCK_USER_1="username"), [530, 230])

    def test_a_number_is_missing(self):
        self.assertEqual(self.blocked(BLOCK_USER_0="root", BLOCK_USER_2="username", BLOCK_USER_40="tester2"), [530, 530])

    def test_a_number_with_zeros_in_front(self):
        self.assertEqual(self.blocked(BLOCK_USER_01="username"), [530, 230])


class ConfigurationTests(unittest.TestCase):
    """With --check: the same reader as the server."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-options-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

    def check(self, line, end="\n"):
        path = os.path.join(self.work, "uftpd.cfg")
        with open(path, "w") as f:
            f.write("FTP_PORT = %d\nUSER_0 = a\nPASSWORD_0 = secret\nHOME_0 = %s\n%s%s" % (PORT, self.work, line, end))
        result = subprocess.run([DEFAULT_BIN, "--check", path], cwd=self.work, capture_output=True, text=True, timeout=20)
        return "the configuration can be read" in result.stdout, result.stdout + result.stderr

    def test_an_important_option_that_says_nothing_stops_the_server(self):
        for name in ("PERMISSIONS_0", "READ_ONLY_0", "ALLOW_FROM_0", "DENY_FROM_0", "UMASK", "UMASK_0", "FORCE_TLS",
                     "TLS_MIN_VERSION", "TLS_CIPHERS", "TLS_REQUIRE_SESSION_REUSE"):
            for line in (name + " =", name + ' = ""', name, name + " true", name + "\ttrue"):
                for end in ("\n", ""):
                    with self.subTest(line=line, end=end):
                        read, text = self.check(line, end)
                        self.assertFalse(read, text)
                        self.assertIn(name, text)

    def test_the_other_options_are_said(self):
        for line, expected in (("LOGIN_TIMEOUT =", "LOGIN_TIMEOUT is empty"), ("BLOCK_USER_0 =", "BLOCK_USER_0 is empty"),
                               ("LOGIN_TIMEOUT 30", "LOGIN_TIMEOUT has no '='"), ("something else", "line 5 has no '='")):
            with self.subTest(line=line):
                read, text = self.check(line)
                self.assertTrue(read, text)
                self.assertIn(expected, text)

    def test_a_line_that_may_be_a_password_is_not_shown(self):
        read, text = self.check("hunter2 topsecret")
        self.assertTrue(read)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("topsecret", text)

    def test_what_is_right_gives_no_warning(self):
        read, text = self.check("# FORCE_TLS =\n\n   \n\t# READ_ONLY_0\nPERMISSIONS_0 = list\nFORCE_TLS = false")
        self.assertTrue(read, text)
        self.assertNotIn("has no '='", text)
        self.assertNotIn("is empty", text)

    def test_the_files_of_the_project_give_no_warning(self):
        for name in ("uftpd.cfg", "packaging/debian/uftpd.cfg", "contrib/systemd/uftpd.cfg", "contrib/docker/uftpd.cfg"):
            with self.subTest(name=name):
                text = subprocess.run([DEFAULT_BIN, "--check", os.path.join(ROOT, name)], cwd=self.work, capture_output=True, text=True, timeout=20)
                self.assertNotIn("has no '='", text.stdout + text.stderr)
                self.assertNotIn("is empty", text.stdout + text.stderr)


class NotAFileTests(Case):
    def test_an_upload_into_a_fifo_is_refused(self):
        server = self.start(max_connections=4)
        fifo = os.path.join(server.home, "fifo")
        os.mkfifo(fifo)
        for command in ("STOR fifo", "APPE fifo", "REST 0\r\nSTOR fifo") * 2:
            with self.subTest(command=command):
                c = self.client(server)
                data = c.pasv()
                c.send(command)
                code = c.read_reply()[0]
                if code == 350:
                    code = c.read_reply()[0]
                self.assertEqual(code, 553)
                self.assertEqual(c.cmd("PWD")[0], 257)
                data.close()
                c.close()

    def test_a_fifo_that_somebody_reads(self):
        server = self.start()
        fifo = os.path.join(server.home, "fifo")
        os.mkfifo(fifo)
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        c = self.client(server)
        self.assertEqual(c.upload("STOR fifo", c.pasv(), b"x"), 553)
        self.assertEqual(os.read(reader, 10), b"")

    def test_a_device_is_refused(self):
        server = self.start()
        os.symlink("/dev/null", os.path.join(server.home, "null"))
        c = self.client(server)
        self.assertNotEqual(c.upload("STOR null", c.pasv(), b"x"), 226)

    def test_files_and_links_to_files_are_as_before(self):
        server = self.start()
        path = os.path.join(server.home, "file")
        os.symlink("file", os.path.join(server.home, "link"))
        c = self.client(server)
        for command, content in (("STOR file", b"abc"), ("APPE file", b"abcabc"), ("STOR link", b"abc"), ("APPE new", b"abc")):
            self.assertEqual(c.upload(command, c.pasv(), b"abc"), 226)
            with open(path if "new" not in command else os.path.join(server.home, "new"), "rb") as f:
                self.assertEqual(f.read(), content)
        self.assertEqual(c.cmd("REST 1")[0], 350)
        self.assertEqual(c.upload("STOR file", c.pasv(), b"Z"), 226)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"aZc")


class TlsClient:
    """TLS in memory: the test chooses when each byte of a record leaves."""

    def __init__(self, server):
        self.sock = socket.create_connection((HOST, PORT), timeout=5)
        self.sock.recv(500)
        self.sock.sendall(b"AUTH TLS\r\n")
        if not self.sock.recv(500).startswith(b"234"):
            self.sock.close()
            raise unittest.SkipTest("no TLS in this build")
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = tls_client_context().wrap_bio(self.incoming, self.outgoing, server_hostname=HOST)
        while True:
            try:
                self.tls.do_handshake()
                self.sock.sendall(self.outgoing.read())
                break
            except ssl.SSLWantReadError:
                self.sock.sendall(self.outgoing.read())
                self.incoming.write(self.sock.recv(65536))
        for line in ("USER " + server.user, "PASS " + server.password):
            self.sock.sendall(self.record(line))
            self.read()

    def record(self, line):
        self.tls.write(line.encode() + b"\r\n")
        return self.outgoing.read()

    def read(self):
        while True:
            try:
                return self.tls.read(4096)
            except ssl.SSLWantReadError:
                data = self.sock.recv(65536)
                if not data:
                    return b""
                self.incoming.write(data)


class TlsErrorTests(Case):
    def test_the_error_of_a_client_does_not_close_another_one(self):
        """Both are read at the same turn: the first sends a record that is not valid, of the second only half a record has come."""
        server = self.start()
        for _ in range(12):
            first, second = TlsClient(server), TlsClient(server)
            self.addCleanup(first.sock.close)
            self.addCleanup(second.sock.close)
            record = second.record("NOOP")
            os.kill(server.process.pid, signal.SIGSTOP)
            try:
                first.sock.sendall(b"\x17\x03\x03\x00\x20" + b"z" * 32)
                second.sock.sendall(record[:9])
                time.sleep(0.05)
            finally:
                os.kill(server.process.pid, signal.SIGCONT)
            time.sleep(0.1)
            try:
                second.sock.sendall(record[9:])
                answer = second.read()
            except OSError as e:
                answer = repr(e).encode()
            self.assertTrue(answer.startswith(b"200"), answer)
            first.sock.close()
            second.sock.close()


class AborTests(Case):
    def replies(self, c, *commands):
        """The codes of the replies, up to the one of PWD."""
        c.send("\r\n".join(commands + ("PWD",)))
        codes = [c.read_reply()[0]]
        while codes[-1] != 257:
            codes.append(c.read_reply()[0])
        return codes[:-1]

    def test_no_transfer_in_progress(self):
        server = self.start()
        c = self.client(server)
        self.assertEqual(self.replies(c, "ABOR"), [226])
        c.cmd("PASV")
        self.assertEqual(self.replies(c, "ABOR"), [226])
        data = c.pasv()
        time.sleep(0.1)
        self.assertEqual(self.replies(c, "ABOR"), [226])
        data.close()
        self.assertEqual(self.replies(c, "PORT 127,0,0,1,200,1", "ABOR"), [200, 226])
        self.assertEqual(self.replies(c, "ABOR"), [226])

    def test_a_transfer_in_progress(self):
        server = self.start()
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(200 << 20)
        c = self.client(server)
        for command in ("RETR big", "STOR new"):
            data = c.pasv()
            self.assertEqual(c.cmd(command)[0], 150)
            self.assertEqual(self.replies(c, "ABOR"), [426, 226])
            data.close()
        c.cmd("PASV")
        self.assertEqual(c.cmd("RETR big")[0], 150)             # nobody connects
        self.assertEqual(self.replies(c, "ABOR"), [426, 226])

    def test_a_transfer_that_has_just_ended(self):
        """Two replies in each case: 226 of the transfer and 226, or 426 and 226."""
        server = self.start()
        with open(os.path.join(server.home, "small"), "wb") as f:
            f.write(b"x" * 1000)
        c = self.client(server)
        for i in range(60):
            data = c.pasv()
            codes = self.replies(c, "RETR small", *(["NOOP"] * (i % 4)), "ABOR")
            self.assertIn([x for x in codes if x != 200], ([150, 226, 226], [150, 426, 226]))
            data.close()


class LinkToTheConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-link-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        os.mkdir(os.path.join(self.work, "real"))
        self.real, self.link = os.path.join(self.work, "real", "server.cfg"), os.path.join(self.work, "uftpd.cfg")
        self.before = "USER_0 = a\nPASSWORD_0 = secret\nHOME_0 = %s\n" % self.work
        with open(self.real, "w") as f:
            f.write(self.before)
        os.symlink("real/server.cfg", self.link)

    def check(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.islink(self.link))
        with open(self.real) as f:
            self.assertNotIn("secret", f.read())
        with open(self.link + ".bak") as f:
            self.assertEqual(f.read(), self.before)
        self.assertEqual(os.listdir(os.path.dirname(self.real)), ["server.cfg"])

    def test_split_users(self):
        self.check(subprocess.run([DEFAULT_BIN, "--split-users", "--config", self.link, "--apply"],
                                  cwd=self.work, capture_output=True, text=True, timeout=20))

    def test_uftpctl(self):
        ctl = os.path.join(self.work, "uftpctl")
        try:
            subprocess.run(["cc", "-D", "OPENSSL_ENABLED", "-o", ctl, os.path.join(ROOT, "tools", "uftpctl.c"), "-lssl", "-lcrypto"],
                           check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest("uftpctl can not be built here: %s" % e)
        self.check(subprocess.run([ctl, "--config", self.link, "--iterations", "1000", "passwd", "a"], input="new\n",
                                  cwd=self.work, capture_output=True, text=True, timeout=20))


class ListOptionsTests(Case):
    def test_more_than_one_group_of_options(self):
        server = self.start()
        for name in ("dir", "dir/sub", "-l dir"):
            os.mkdir(os.path.join(server.home, name))
        for name in ("dir/in", "dir/.hidden", "-l dir/dash"):
            open(os.path.join(server.home, name), "w").close()
        c = self.client(server)

        def names(command):
            code, text = c.download(command, c.pasv())
            self.assertEqual(code, 226, command)
            return sorted(x.split()[-1] for x in text.decode().splitlines() if not x.startswith("total"))

        self.assertEqual(names("LIST -a -l"), names("LIST -al"))
        self.assertEqual(names("LIST -l -a dir"), names("LIST -la dir"))
        self.assertEqual(names("LIST -l -t -r dir"), ["in", "sub"])
        self.assertEqual(names("NLST -l -t dir"), ["dir/in", "dir/sub"])
        self.assertEqual(names("LIST -a -l dir"), [".", "..", "dash"])            # a directory with this name is there: it is the name, as before
        os.remove(os.path.join(server.home, "-l dir", "dash"))
        os.rmdir(os.path.join(server.home, "-l dir"))
        self.assertEqual(names("LIST -a -l dir"), [".", "..", ".hidden", "in", "sub"])
        self.assertIn("sub", c.cmd("STAT -a -l dir")[1])
        self.assertTrue(c.cmd("STAT -a -l")[1].startswith("211"))
        c.download("LIST -a -l missing", c.pasv())
        self.assertEqual(c.download("LIST -a -l missing", c.pasv())[0], 550)
        self.assertEqual(c.cmd("PWD")[0], 257)

    def test_the_letter_can_be_anywhere(self):
        server = self.start()
        os.mkdir(os.path.join(server.home, "dir"))
        for name in ("dir/in", "dir/.hidden"):
            open(os.path.join(server.home, name), "w").close()
        c = self.client(server)
        plain, almost, everything = ["in"], [".hidden", "in"], [".", "..", ".hidden", "in"]
        for options, expected in (("-la", everything), ("-al", everything), ("-ltra", everything), ("-l -a", everything), ("-l -t -ra", everything),
                                  ("-lA", almost), ("-Al", almost), ("-l -A", almost),
                                  ("-aA", almost), ("-Aa", everything), ("-a -A", almost),        # the last one, as ls
                                  ("-l", plain), ("-ltr", plain), ("-", plain),
                                  ("--all", plain), ("-l --all", plain), ("--all -l", plain), ("--sort -a", everything), ("-a --sort", everything)):
            for command, prefix in (("LIST", ""), ("NLST", "dir/")):
                code, text = c.download("%s %s dir" % (command, options), c.pasv())
                self.assertEqual(code, 226, options)
                names = sorted(x.split()[-1] for x in text.decode().splitlines() if not x.startswith("total"))
                self.assertEqual(names, [prefix + x for x in expected], command + " " + options)
            code, text = c.cmd("STAT %s dir" % options)
            self.assertEqual((code, ".hidden" in text), (213, ".hidden" in expected), "STAT " + options)
        code, text = c.download("LIST -la", c.pasv())                 # and without a path
        self.assertEqual((code, len([x for x in text.decode().splitlines() if x.split()[-1] in (".", "..", "dir")])), (226, 3))


if __name__ == "__main__":
    unittest.main()
