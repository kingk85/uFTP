"""The data of the worker while it ends, and the fields shared by the threads.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_worker_data_races.py -v
Environment overrides: UFTP_BIN, UFTP_WORKER_RACES_PORT (default 2375).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402

PORT = int(os.environ.get("UFTP_WORKER_RACES_PORT", "2375"))

# Makes the window wide: the control thread stops after it has seen the data connection ready (the mutex of the client, not a
# global one and not the recursive one of the writes), the worker stops inside its cleanup (SSL_free).
PRELOAD = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>
static int isMain(void) { return syscall(SYS_gettid) == getpid(); }
int pthread_mutex_lock(pthread_mutex_t *mutex)
{
    static int (*real)(pthread_mutex_t *);
    Dl_info info;
    if (real == NULL)
        real = (int (*)(pthread_mutex_t *))dlsym(RTLD_NEXT, "pthread_mutex_lock");
    if (mutex->__data.__kind == PTHREAD_MUTEX_TIMED_NP && isMain() && access("@MARK@", F_OK) == 0 && dladdr(mutex, &info) == 0)
        usleep(300000);
    return real(mutex);
}
void SSL_free(void *ssl)
{
    static void (*real)(void *);
    if (real == NULL)
        real = (void (*)(void *))dlsym(RTLD_NEXT, "SSL_free");
    if (!isMain())
        usleep(900000);
    real(ssl);
}
"""


class RaceCase(unittest.TestCase):
    def start(self, **options):
        server = UFTPTestServer(port=PORT, **options)
        self.addCleanup(server.stop)
        server.start()
        return server

    def client(self, server):
        c = FtpControl(PORT, server.user, server.password, login=False, timeout=20)
        self.addCleanup(c.close)
        try:
            c.start_tls()
        except AssertionError as e:
            self.skipTest("no TLS in this build: %s" % e)
        c.login()
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT P")[0], 200)
        return c

    def listing(self, c, command="LIST"):
        data = c.data_tls()
        self.assertEqual(c.cmd(command)[0], 150)
        text = b""
        while True:
            part = data.recv(4096)
            if not part:
                break
            text += part
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        return text


class OptionsOfAListTests(RaceCase):
    def test_the_worker_ends_while_the_list_is_read(self):
        work = tempfile.mkdtemp(prefix="uftp-races-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        source, library, mark = (os.path.join(work, n) for n in ("p.c", "p.so", "mark"))
        with open(source, "w") as f:
            f.write(PRELOAD.replace("@MARK@", mark))
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest("no compiler: %s" % e)
        linked = subprocess.run(["ldd", DEFAULT_BIN], capture_output=True).stdout
        if b"asan" in linked or b"tsan" in linked:
            self.skipTest("LD_PRELOAD and the sanitizers do not go together")

        server = self.start(extra_env={"LD_PRELOAD": library})
        c = self.client(server)
        data = c.pasv()
        open(mark, "w").close()
        c.send("LIST -a")
        time.sleep(0.1)
        data.close()
        self.assertEqual(c.read_reply()[0], 425)
        os.unlink(mark)
        time.sleep(1.5)
        # the server stopped here: "Unable to free memory not previously allocated"
        for _ in range(2):
            self.listing(c, "LIST -a")
        self.assertTrue(server.is_running())

    def test_options_of_one_list_do_not_stay_for_the_next(self):
        server = self.start()
        open(os.path.join(server.home, ".hidden"), "w").close()
        c = self.client(server)
        for _ in range(3):
            self.assertIn(b".hidden", self.listing(c, "LIST -a"))
            self.assertNotIn(b".hidden", self.listing(c, "LIST"))
            self.assertIn(b".hidden", self.listing(c, "NLST -A"))
            self.assertNotIn(b".hidden", self.listing(c, "NLST"))

    def test_a_refused_list_leaves_no_options(self):
        server = self.start()
        open(os.path.join(server.home, ".hidden"), "w").close()
        c = self.client(server)
        data = c.data_tls()
        self.assertEqual(c.cmd("LIST -a missing")[0], 550)
        self.assertEqual(c.cmd("LIST")[0], 150)
        text = b""
        while True:
            part = data.recv(4096)
            if not part:
                break
            text += part
        self.assertNotIn(b".hidden", text)
        self.assertEqual(c.read_reply()[0], 226)

    def test_the_options_last_for_the_whole_listing(self):
        """Commands that come during the listing empty the last command of the client, not the one of the worker."""
        server = self.start()
        for i in range(300):
            open(os.path.join(server.home, ".h%03d" % i), "w").close()
        c = self.client(server)
        data = c.data_tls()
        c.send("LIST -a\r\nNOOP\r\nNOOP\r\nPWD")
        text = b""
        while True:
            part = data.recv(4096)
            if not part:
                break
            text += part
        self.assertIn(b".h299", text)
        self.assertEqual(sorted(c.read_reply()[0] for _ in range(5)), [150, 200, 200, 226, 257])

    def test_many_lists_whose_data_connection_is_closed(self):
        server = self.start(max_connections=20, max_per_ip=20)
        errors = []

        clients = [self.client(server) for _ in range(6)]        # here: a test is skipped from its own thread

        def work(n):
            try:
                c = clients[n]
                for i in range(60):
                    data = c.pasv()
                    if (n + i) % 2:
                        c.send("LIST -a")
                        data.close()
                    else:
                        data.close()
                        c.send("LIST -a")
                    code = c.read_reply()[0]
                    assert code in (150, 425), code
                    if code == 150:
                        code = c.read_reply()[0]
                        assert code in (226, 426), code
                self.listing(c, "LIST -a")
            except Exception as e:                               # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(server.is_running())


class DescriptorTests(RaceCase):
    """A worker that is stopped while it opens its passive port loses no descriptor."""

    def check(self, commands, tls=False):
        server = self.start()

        def descriptors():
            return len(os.listdir("/proc/%d/fd" % server.process.pid))

        FtpControl(PORT, server.user, server.password).close()
        time.sleep(0.5)
        before = descriptors()
        c = self.client(server) if tls else FtpControl(PORT, server.user, server.password, timeout=20)
        for _ in range(100):
            c.send("\r\n".join(commands + ["PWD"]))
            while c.read_reply()[0] != 257:
                pass
        c.close()
        time.sleep(1)
        self.assertLessEqual(descriptors(), before + 1)

    def test_pasv_and_abor(self):
        self.check(["PASV", "ABOR"])

    def test_pasv_twice(self):
        self.check(["PASV", "PASV", "ABOR"])

    def test_epsv_twice(self):
        self.check(["EPSV", "EPSV"], tls=True)

    def test_pasv_and_port(self):
        self.check(["PASV", "PORT 127,0,0,1,200,1", "ABOR"])

    def check_upload(self, hook, length):
        """The function of the hook stays half a second more, at a point where a thread can be stopped."""
        work = tempfile.mkdtemp(prefix="uftp-races-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        source, library = os.path.join(work, "p.c"), os.path.join(work, "p.so")
        with open(source, "w") as f:
            f.write(hook)
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest("no compiler: %s" % e)
        linked = subprocess.run(["ldd", DEFAULT_BIN], capture_output=True).stdout
        if b"asan" in linked or b"tsan" in linked:
            self.skipTest("LD_PRELOAD and the sanitizers do not go together")
        server = self.start(extra_env={"LD_PRELOAD": library})
        c = FtpControl(PORT, server.user, server.password, timeout=20)
        self.addCleanup(c.close)
        for _ in range(3):
            data = c.pasv()
            self.assertEqual(c.cmd("STOR up")[0], 150)
            data.sendall(b"x" * length)
            data.close()
            time.sleep(0.2)
            c.send("ABOR\r\nPWD")
            while c.read_reply()[0] != 257:
                pass
        time.sleep(1)
        self.assertTrue(server.is_running())
        opened = [os.readlink("/proc/%d/fd/%s" % (server.process.pid, n)) for n in os.listdir("/proc/%d/fd" % server.process.pid)]
        self.assertEqual([n for n in opened if n.endswith("/up")], [])

    HOOK = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
static int isMain(void) { return syscall(SYS_gettid) == getpid(); }
"""

    def test_an_upload_stopped_while_its_file_is_opened(self):
        body = r"""
FILE *%s(const char *path, const char *mode)
{
    FILE *(*real)(const char *, const char *) = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "%s");
    FILE *file = real(path, mode);
    if (!isMain() && mode[0] == 'w')
        usleep(500000);
    return file;
}
"""
        self.check_upload(self.HOOK + body % ("fopen", "fopen") + body % ("fopen64", "fopen64"), 100)

    def test_an_upload_stopped_while_its_file_is_closed(self):
        self.check_upload(self.HOOK + r"""
int fclose(FILE *file)
{
    int (*real)(FILE *) = (int (*)(FILE *))dlsym(RTLD_NEXT, "fclose");
    int returnCode = real(file);
    if (!isMain())
        usleep(500000);
    return returnCode;
}
""", 100)


if __name__ == "__main__":
    unittest.main()
