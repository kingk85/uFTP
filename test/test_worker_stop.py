"""A data worker that does not end at once (a disk that hangs) does not stop the other clients.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_worker_stop.py -v
Environment overrides: UFTP_BIN, UFTP_WORKER_STOP_PORT (default 2370).
"""

import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_WORKER_STOP_PORT", "2370"))
HANG = 3                                # seconds of a write
LIMIT = 0.5                             # the other clients

# a write of a transfer that hangs inside the kernel: it can not be cancelled
PRELOAD = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
size_t fwrite(const void *buffer, size_t size, size_t count, FILE *file)
{
    static size_t (*real)(const void *, size_t, size_t, FILE *);
    if (real == NULL)
        real = (size_t (*)(const void *, size_t, size_t, FILE *))dlsym(RTLD_NEXT, "fwrite");
    if (size * count >= 2000)
    {
        int old;
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
        usleep(3000000);
        pthread_setcancelstate(old, NULL);
    }
    return real(buffer, size, count, file);
}
"""


# the search of the name of an owner, which can use a socket of the system (nscd, systemd, LDAP...) and takes its time
SLOW_NAMES = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pwd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int getpwuid_r(uid_t uid, struct passwd *entry, char *buffer, size_t size, struct passwd **result)
{
    int (*real)(uid_t, struct passwd *, char *, size_t, struct passwd **) =
        (int (*)(uid_t, struct passwd *, char *, size_t, struct passwd **))dlsym(RTLD_NEXT, "getpwuid_r");
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    usleep(200000);
    close(fd);
    return real(uid, entry, buffer, size, result);
}
"""


class PreloadCase(unittest.TestCase):
    SOURCE = PRELOAD

    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="uftp-worker-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        source, cls.library = os.path.join(cls.work, "p.c"), os.path.join(cls.work, "p.so")
        with open(source, "w") as f:
            f.write(cls.SOURCE)
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", cls.library, source, "-ldl"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise unittest.SkipTest("no compiler: %s" % e)
        if b"asan" in subprocess.run(["ldd", DEFAULT_BIN], capture_output=True).stdout:
            raise unittest.SkipTest("LD_PRELOAD and AddressSanitizer do not go together")

    def start(self, **options):
        server = UFTPTestServer(port=PORT, extra_env={"LD_PRELOAD": self.library}, **options)
        self.addCleanup(server.stop)
        server.start()
        return server

    def client(self, server, tls=False):
        c = FtpControl(PORT, server.user, server.password, login=False, timeout=20)
        self.addCleanup(c.close)
        if tls:
            try:
                c.start_tls()
            except AssertionError as e:
                self.skipTest("no TLS in this build: %s" % e)
        c.login()
        return c


class SlowNamesCase(PreloadCase):
    SOURCE = SLOW_NAMES

    def test_a_listing_stopped_during_the_search_of_the_owner_keeps_nothing_open(self):
        server = self.start()
        c = self.client(server)
        open(os.path.join(server.home, "f"), "w").close()
        descriptors = "/proc/%d/fd" % server.process.pid
        self.assertEqual(c.download("LIST", c.pasv())[0], 226)
        before = len(os.listdir(descriptors))
        for _ in range(8):
            data = c.pasv()
            self.assertEqual(c.cmd("LIST")[0], 150)
            time.sleep(0.05)
            c.send("ABOR")
            self.assertIn(c.read_reply()[0], (226, 426))
            self.assertEqual(c.read_reply()[0], 226)
            data.close()
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertLessEqual(len(os.listdir(descriptors)), before)


class HangingDiskCase(PreloadCase):
    def hang(self, c, tls=False):
        """An upload whose worker is inside the write."""
        if tls:
            self.assertEqual(c.cmd("PBSZ 0")[0], 200)
            self.assertEqual(c.cmd("PROT P")[0], 200)
        data = c.pasv()
        if tls:
            data = c.data_tls(raw=data)
        self.addCleanup(data.close)
        self.assertEqual(c.cmd("STOR up")[0], 150)
        data.sendall(b"x" * 4000)
        time.sleep(0.4)
        return data

    def served(self, other, seconds=HANG):
        worst, end = 0, time.monotonic() + seconds
        while time.monotonic() < end:
            start = time.monotonic()
            self.assertEqual(other.cmd("NOOP")[0], 200)
            worst = max(worst, time.monotonic() - start)
            time.sleep(0.02)
        self.assertLess(worst, LIMIT)

    def in_step(self, c):
        self.assertEqual(c.cmd("NOOP")[0], 200)
        self.assertEqual(c.cmd("SYST")[0], 215)

    # ---- the commands that stop the worker ----------------------------------
    def check(self, command, codes, tls=False):
        server = self.start()
        other, c = self.client(server), self.client(server, tls)
        self.hang(c, tls)
        c.send(command)
        self.served(other)
        self.assertEqual([c.read_reply()[0] for _ in codes], codes)
        return server, c

    def test_pasv(self):
        _, c = self.check("PASV", [227])
        self.in_step(c)

    def test_epsv_over_tls(self):
        _, c = self.check("EPSV", [229], tls=True)
        self.in_step(c)

    def test_abor(self):
        server, c = self.check("ABOR", [426, 226])
        self.in_step(c)
        self.assertEqual(c.upload("STOR small", c.pasv(), b"abc"), 226)

    def test_port(self):
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            _, c = self.check("PORT 127,0,0,1,%d,%d" % (port // 256, port % 256), [200])
            self.in_step(c)

    def test_eprt(self):
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            _, c = self.check("EPRT |1|127.0.0.1|%d|" % listener.getsockname()[1], [200])
            self.in_step(c)

    def test_user(self):
        server, c = self.check("USER %s" % "username", [426, 331])
        self.assertEqual(c.cmd("PASS %s" % server.password)[0], 230)
        self.in_step(c)

    def test_auth(self):
        server = self.start()
        other, c = self.client(server), self.client(server)
        self.hang(c)
        c.send("AUTH TLS")
        self.served(other)
        code, _ = c.read_reply()
        if code == 502:
            self.skipTest("no TLS in this build")
        self.assertEqual(code, 234)
        c.sock = tls_client_context().wrap_socket(c.sock, server_hostname=HOST)
        c.file = c.sock.makefile("rb")
        c.login()
        self.in_step(c)

    def test_the_commands_behind_are_answered_in_order(self):
        _, c = self.check("ABOR\r\nNOOP\r\nPWD\r\nSYST", [426, 226, 200, 257, 215])
        self.in_step(c)

    def test_two_commands_that_stop_the_worker(self):
        """Each one gets its reply: the first PASV 227, or 425 if the second one was faster."""
        _, c = self.check("PASV\r\nPASV\r\nABOR", [])
        codes = [c.read_reply()[0] for _ in range(3)]
        self.assertTrue(set(codes[:2]) <= {227, 425}, codes)
        self.assertEqual(codes[2], 226)                     # no transfer: the second PASV has stopped it
        self.in_step(c)

    # ---- the connection that ends -------------------------------------------
    def leave(self, how, tls=False):
        server = self.start(max_connections=2)
        other, c = self.client(server), self.client(server, tls)
        self.hang(c, tls)
        how(c)
        self.served(other, HANG + 0.5)
        again = self.client(server)                              # the slot is free again
        self.in_step(again)
        self.assertTrue(server.is_running())

    @staticmethod
    def reset(c):
        c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.file.close()
        c.sock.close()

    def test_the_client_goes_away(self):
        self.leave(self.reset)

    def test_a_tls_client_goes_away(self):
        self.leave(self.reset, tls=True)

    def test_quit(self):
        """RFC 959 4.1.1: the upload ends first, and the others are served also when the disk takes its time."""
        server = self.start(max_connections=2)
        other, c = self.client(server), self.client(server)
        data = self.hang(c)
        c.send("QUIT")
        data.close()
        self.served(other)
        self.assertEqual([c.read_reply()[0] for _ in range(2)], [226, 221])
        self.assertEqual(c.file.readline(), b"")
        self.assertEqual(os.path.getsize(os.path.join(server.home, "up")), 4000)
        self.in_step(self.client(server))                        # the slot is free again

    def test_the_client_goes_away_after_quit(self):
        def how(c):
            c.send("QUIT")
            time.sleep(0.2)
            self.reset(c)
        self.leave(how)

    def test_the_client_goes_away_while_its_command_waits(self):
        def how(c):
            c.send("PASV")
            time.sleep(0.2)
            self.reset(c)
        self.leave(how)

    def test_a_full_server(self):
        server = self.start(max_connections=2)
        other, c = self.client(server), self.client(server)
        self.hang(c)
        c.send("USER nobody")
        time.sleep(0.2)
        with socket.create_connection((HOST, PORT), timeout=5) as third:
            self.served(other, 1)
            self.assertTrue(third.recv(100).startswith(b"421"))
        self.assertEqual([c.read_reply()[0], c.read_reply()[0]], [426, 331])

    def test_the_idle_timeout_while_the_command_waits(self):
        server = self.start(idle_timeout=1)
        c = self.client(server)
        self.hang(c)
        c.send("PASV")
        self.assertEqual(c.read_reply()[0], 227)

    def test_the_orderly_stop_while_the_command_waits(self):
        server = self.start(extra_config={"SHUTDOWN_GRACE_SECONDS": 10})
        c = self.client(server)
        self.hang(c)
        c.send("ABOR")
        time.sleep(0.2)
        start = time.monotonic()
        server.process.send_signal(signal.SIGTERM)
        self.assertEqual(server.process.wait(10), 0)
        self.assertLess(time.monotonic() - start, HANG + 3)

    def test_the_server_does_not_spin(self):
        server = self.start()
        c = self.client(server)
        self.hang(c)
        c.send("PASV")

        def cpu():
            with open("/proc/%d/stat" % server.process.pid) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

        before = cpu()
        time.sleep(1.5)
        self.assertLess(cpu() - before, 0.4)
        self.assertEqual(c.read_reply()[0], 227)


class NormalTests(unittest.TestCase):
    """The usual case: the worker ends at once, and nothing is slower."""

    @classmethod
    def setUpClass(cls):
        cls.server = UFTPTestServer(port=PORT + 1, max_connections=60, max_per_ip=60)
        cls.server.start()
        with open(os.path.join(cls.server.home, "f"), "wb") as f:
            f.write(b"x" * 100)
        with open(os.path.join(cls.server.home, "big"), "wb") as f:
            f.truncate(500 << 20)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def client(self):
        c = FtpControl(PORT + 1, self.server.user, self.server.password, timeout=20)
        self.addCleanup(c.close)
        return c

    def test_small_transfers_one_after_the_other(self):
        c = self.client()
        start = time.monotonic()
        for _ in range(200):
            self.assertEqual(c.download("RETR f", c.pasv())[0], 226)
        self.assertLess(time.monotonic() - start, 5)             # 25 ms each would be slow already

    def test_aborted_transfers_one_after_the_other(self):
        c = self.client()
        start = time.monotonic()
        for i in range(60):
            data = c.pasv()
            self.assertEqual(c.cmd("RETR big")[0], 150)
            if i % 2:
                data.recv(1000)
            self.assertEqual(c.cmd("ABOR")[0], 426)
            self.assertEqual(c.read_reply()[0], 226)
            data.close()
        self.assertLess(time.monotonic() - start, 8)
        self.assertEqual(c.download("RETR f", c.pasv())[0], 226)

    def test_many_clients_that_stop_and_leave(self):
        errors = []

        def work(n):
            try:
                for i in range(12):
                    c = FtpControl(PORT + 1, self.server.user, self.server.password, timeout=20)
                    data = c.pasv()
                    assert c.cmd("RETR big")[0] == 150
                    kind = (n + i) % 5
                    if kind == 0:
                        assert [c.cmd("ABOR")[0], c.read_reply()[0]] == [426, 226]
                    elif kind == 1:
                        assert c.cmd("PASV")[0] == 227
                    elif kind == 2:
                        assert [c.cmd("USER username")[0], c.read_reply()[0]] == [426, 331]
                    elif kind == 3:
                        HangingDiskCase.reset(c)
                    data.close()
                    c.close()
            except Exception as e:                               # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=work, args=(n,)) for n in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(self.server.is_running())
        time.sleep(1)
        with_threads = len(os.listdir("/proc/%d/task" % self.server.process.pid))
        self.assertLess(with_threads, 8)                         # no worker is left
        c = self.client()
        self.assertEqual(c.download("RETR f", c.pasv())[0], 226)


if __name__ == "__main__":
    unittest.main()
