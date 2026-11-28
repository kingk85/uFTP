"""The other places uFTP can write its log, and the standard log of the transfers (all off by default):

  * XFERLOG_FILE: one line per transfer in the xferlog format of wu-ftpd (read by logwatch, xferstats...);
  * SYSLOG_ENABLED / SYSLOG_FACILITY: every log line also to syslog, with the priority of its kind;
  * LOG_TO_STDERR: every log line also on stderr (docker logs, journalctl).
  With MAXIMUM_LOG_FILES = 0 and one of the last two on, the lines go only there (no file).

syslog needs no daemon here: a small library loaded with LD_PRELOAD takes the place of openlog()/syslog() and writes what
it is given to a file, so the test checks the calls (priority, facility, text). It needs a C compiler, and a server that is
not statically linked.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_logging_sinks.py -v
Environment overrides:  UFTP_BIN, UFTP_SINKS_PORT (base control port, default 2170; the classes use the next ports)
"""

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_SINKS_PORT", "2170"))

# wu-ftpd xferlog: current-time transfer-time remote-host file-size filename transfer-type special-action-flag direction
# access-mode username service-name authentication-method authenticated-user-id completion-status
XFERLOG = re.compile(r"^([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4}) (\d+) (\S+) (\d+) (\S+) ([ab]) ([CUT_]) ([oid]) "
                     r"([agr]) (\S+) (\S+) ([01]) (\S+) ([ci])$")

SHIM_SOURCE = r"""
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>

static void put(const char *kind, int a, int b, const char *text)
{
    const char *path = getenv("UFTP_SYSLOG_CAPTURE");
    FILE *file = path ? fopen(path, "a") : NULL;
    if (!file) return;
    fprintf(file, "%s|%d|%d|%s\n", kind, a, b, text ? text : "");
    fclose(file);
}

void openlog(const char *ident, int option, int facility) { put("OPEN", option, facility, ident); }
void closelog(void) {}

void vsyslog(int priority, const char *format, va_list args)
{
    char text[4096];
    vsnprintf(text, sizeof(text), format, args);
    put("LOG", priority, 0, text);
}
void syslog(int priority, const char *format, ...) { va_list a; va_start(a, format); vsyslog(priority, format, a); va_end(a); }
void __vsyslog_chk(int priority, int flag, const char *format, va_list args) { (void)flag; vsyslog(priority, format, args); }
void __syslog_chk(int priority, int flag, const char *format, ...) { va_list a; va_start(a, format); (void)flag; vsyslog(priority, format, a); va_end(a); }
"""

LOG_FTP_FACILITY = 11 << 3
LOG_LOCAL3_FACILITY = 19 << 3
LOG_INFO, LOG_WARNING = 6, 4


class SinkCase(unittest.TestCase):
    server_port = PORT

    def make(self, **config):
        extra_env = config.pop("_env", None)
        server = UFTPTestServer(port=self.server_port, idle_timeout=60, extra_config=config, extra_env=extra_env)
        self.addCleanup(server.stop)
        return server

    def started(self, **config):
        server = self.make(**config)
        try:
            server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))
        return server

    def connect(self, server):
        c = FtpControl(self.server_port, server.user, server.password)
        self.addCleanup(c.close)
        return c

    @staticmethod
    def wait_for(read, wanted, timeout=6):
        deadline = time.monotonic() + timeout
        while True:
            value = read()
            if wanted(value) or time.monotonic() > deadline:
                return value
            time.sleep(0.2)


# ---------------------------------------------------------------------------------------
class XferLogTests(SinkCase):
    server_port = PORT

    def xferlog(self, server, lines=1):
        path = os.path.join(server.workdir, "xferlog")

        def read():
            try:
                with open(path) as f:
                    return [line.rstrip("\n") for line in f if line.strip()]
            except OSError:
                return []
        return self.wait_for(read, lambda found: len(found) >= lines)

    def parse(self, line):
        match = XFERLOG.match(line)
        self.assertIsNotNone(match, f"not in the xferlog format: {line!r}")
        keys = ("time", "seconds", "host", "bytes", "path", "type", "special", "direction", "access", "user",
                "service", "auth", "authid", "status")
        return dict(zip(keys, match.groups()))

    def test_an_upload_and_a_download_are_logged_in_the_standard_format(self):
        server = self.started(XFERLOG_FILE="{workdir}/xferlog", MAXIMUM_LOG_FILES=1)
        c = self.connect(server)
        self.assertEqual(c.upload("STOR report.bin", c.pasv(), b"x" * 5000), 226)
        self.assertEqual(c.download("RETR report.bin", c.pasv()), (226, b"x" * 5000))
        lines = self.xferlog(server, 2)
        self.assertEqual(len(lines), 2, lines)
        up, down = self.parse(lines[0]), self.parse(lines[1])
        for record, direction in ((up, "i"), (down, "o")):
            self.assertEqual(record["direction"], direction)
            self.assertEqual(record["bytes"], "5000")
            self.assertEqual(record["path"], "/report.bin")        # the path the user sees, not the one of the server
            self.assertEqual(record["host"], "127.0.0.1")          # not ::ffff:127.0.0.1
            self.assertEqual(record["user"], server.user)
            self.assertEqual(record["type"], "b")
            self.assertEqual(record["special"], "_")
            self.assertEqual(record["access"], "r")
            self.assertEqual(record["service"], "ftp")
            self.assertEqual(record["auth"], "0")
            self.assertEqual(record["authid"], "*")
            self.assertEqual(record["status"], "c")
            self.assertLessEqual(int(record["seconds"]), 3)

    def test_spaces_in_a_name_become_underscores_so_the_line_has_fixed_fields(self):
        server = self.started(XFERLOG_FILE="{workdir}/xferlog", MAXIMUM_LOG_FILES=1)
        c = self.connect(server)
        self.assertEqual(c.upload("STOR my holiday photo.jpg", c.pasv(), b"jpg"), 226)
        record = self.parse(self.xferlog(server)[0])
        self.assertEqual(record["path"], "/my_holiday_photo.jpg")

    def test_a_download_broken_by_the_client_is_logged_as_incomplete_with_the_bytes_sent(self):
        server = self.started(XFERLOG_FILE="{workdir}/xferlog", MAXIMUM_LOG_FILES=1)
        size = 64 << 20
        with open(os.path.join(server.home, "big.bin"), "wb") as f:
            f.truncate(size)                                       # a sparse file: too big for the socket buffers
        c = self.connect(server)
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big.bin")[0], 150)
        data.recv(1000)
        data.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))   # reset
        data.close()
        self.assertEqual(c.read_reply()[0], 426)
        record = self.parse(self.xferlog(server)[0])
        self.assertEqual(record["status"], "i")
        self.assertEqual(record["direction"], "o")
        self.assertEqual(record["path"], "/big.bin")
        self.assertTrue(0 < int(record["bytes"]) < size, record["bytes"])

    def test_lines_are_appended_and_the_file_is_not_readable_by_everybody(self):
        server = self.started(XFERLOG_FILE="{workdir}/xferlog", MAXIMUM_LOG_FILES=1)
        c = self.connect(server)
        for number in range(3):
            self.assertEqual(c.upload(f"STOR f{number}.txt", c.pasv(), b"data"), 226)
        lines = self.xferlog(server, 3)
        self.assertEqual([self.parse(line)["path"] for line in lines], ["/f0.txt", "/f1.txt", "/f2.txt"])
        mode = os.stat(os.path.join(server.workdir, "xferlog")).st_mode & 0o777
        self.assertEqual(mode & 0o007, 0, oct(mode))

    def test_it_works_without_the_normal_log(self):
        server = self.started(XFERLOG_FILE="{workdir}/xferlog", MAXIMUM_LOG_FILES=0)
        c = self.connect(server)
        self.assertEqual(c.upload("STOR only.txt", c.pasv(), b"data"), 226)
        self.assertEqual(self.parse(self.xferlog(server)[0])["path"], "/only.txt")
        self.assertEqual(os.listdir(os.path.join(server.workdir, "log")), [])

    def test_nothing_is_written_when_the_option_is_not_set(self):
        server = self.started(MAXIMUM_LOG_FILES=1)
        c = self.connect(server)
        self.assertEqual(c.upload("STOR plain.txt", c.pasv(), b"data"), 226)
        time.sleep(1)
        self.assertFalse(os.path.exists(os.path.join(server.workdir, "xferlog")))


# ---------------------------------------------------------------------------------------
class SyslogTests(SinkCase):
    server_port = PORT + 1

    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise unittest.SkipTest("no C compiler for the syslog capture library")
        cls.work = tempfile.mkdtemp(prefix="uftp-syslog-shim-")
        source = os.path.join(cls.work, "shim.c")
        with open(source, "w") as f:
            f.write(SHIM_SOURCE)
        cls.shim = os.path.join(cls.work, "shim.so")
        result = subprocess.run([compiler, "-shared", "-fPIC", "-o", cls.shim, source], capture_output=True)
        if result.returncode != 0:
            raise unittest.SkipTest("the syslog capture library does not compile: " + result.stderr.decode()[:200])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def capture_file(self):
        path = os.path.join(self.work, f"capture-{self.id().split('.')[-1]}")
        if os.path.exists(path):
            os.remove(path)
        return path

    def syslog_server(self, **config):
        capture = self.capture_file()
        server = self.started(_env={"LD_PRELOAD": self.shim, "UFTP_SYSLOG_CAPTURE": capture}, **config)
        return server, capture

    @staticmethod
    def calls(capture):
        try:
            with open(capture) as f:
                rows = [line.rstrip("\n").split("|", 3) for line in f]
        except OSError:
            return [], []
        opens = [r for r in rows if r[0] == "OPEN"]
        logs = [(int(r[1]), r[3]) for r in rows if r[0] == "LOG"]
        return opens, logs

    def test_with_the_option_off_syslog_is_not_used(self):
        server, capture = self.syslog_server(MAXIMUM_LOG_FILES=1)
        self.connect(server)
        time.sleep(1.5)
        self.assertEqual(self.calls(capture), ([], []))

    def test_lines_go_to_syslog_with_the_priority_of_their_kind(self):
        server, capture = self.syslog_server(SYSLOG_ENABLED="true", MAXIMUM_LOG_FILES=1)
        c = self.connect(server)                                   # a login: [ACCESS]
        bad = FtpControl(self.server_port, login=False)
        self.addCleanup(bad.close)
        bad.cmd(f"USER {server.user}")
        self.assertEqual(bad.cmd("PASS not-the-password")[0], 530)  # a failed login: [SECURITY]

        opens, logs = self.wait_for(lambda: self.calls(capture),
                                    lambda found: any("login failed" in t for _, t in found[1]) and any("login ok" in t for _, t in found[1]))
        self.assertTrue(opens, "openlog() was not called")
        self.assertEqual(opens[-1][3], "uftp")                       # the identity
        self.assertEqual(int(opens[-1][2]), LOG_FTP_FACILITY)        # the default facility
        ok = [(p, t) for p, t in logs if "login ok" in t]
        failed = [(p, t) for p, t in logs if "login failed" in t]
        self.assertTrue(ok and failed, logs)
        self.assertEqual(ok[0][0], LOG_INFO)
        self.assertEqual(failed[0][0], LOG_WARNING)
        self.assertTrue(ok[0][1].startswith("[ACCESS] "), ok[0][1])
        self.assertTrue(failed[0][1].startswith("[SECURITY] "), failed[0][1])
        for _, text in logs:                                         # syslog adds its own time and pid
            self.assertNotRegex(text, r"^\d{4}-\d\d-\d\d_")
            self.assertNotIn("[pid ", text)
            self.assertNotIn(" - File ", text)

    def test_the_facility_can_be_chosen(self):
        server, capture = self.syslog_server(SYSLOG_ENABLED="true", SYSLOG_FACILITY="local3", MAXIMUM_LOG_FILES=1)
        self.connect(server)
        opens, _ = self.wait_for(lambda: self.calls(capture), lambda found: bool(found[0]))
        self.assertEqual(int(opens[-1][2]), LOG_LOCAL3_FACILITY)

    def test_an_unknown_facility_stops_the_server_and_says_so(self):
        server = self.make(SYSLOG_ENABLED="true", SYSLOG_FACILITY="no-such-facility", MAXIMUM_LOG_FILES=1)
        self.assertEqual(server.run_until_exit(timeout=4), 1)
        self.assertIn("SYSLOG_FACILITY", server.read_log())

    def test_syslog_works_without_the_log_files(self):
        server, capture = self.syslog_server(SYSLOG_ENABLED="true", MAXIMUM_LOG_FILES=0)
        self.connect(server)
        _, logs = self.wait_for(lambda: self.calls(capture), lambda found: any("login ok" in t for _, t in found[1]))
        self.assertTrue(any("login ok" in t for _, t in logs), logs)
        self.assertEqual(os.listdir(os.path.join(server.workdir, "log")), [])     # no file of the log

    def test_a_fatal_error_reaches_syslog_with_a_high_priority(self):
        blocker = socket.socket()
        self.addCleanup(blocker.close)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("0.0.0.0", self.server_port))
        blocker.listen(1)
        capture = self.capture_file()
        server = self.make(SYSLOG_ENABLED="true", MAXIMUM_LOG_FILES=1,
                           _env={"LD_PRELOAD": self.shim, "UFTP_SYSLOG_CAPTURE": capture})
        self.assertEqual(server.run_until_exit(check_port=False), 1)
        _, logs = self.calls(capture)
        fatal = [(p, t) for p, t in logs if "[FATAL]" in t]
        self.assertTrue(fatal, logs)
        self.assertEqual(fatal[0][0], 2)                              # LOG_CRIT


# ---------------------------------------------------------------------------------------
class StderrSinkTests(SinkCase):
    server_port = PORT + 2

    def test_lines_also_go_to_stderr(self):
        server = self.started(LOG_TO_STDERR="true", MAXIMUM_LOG_FILES=1)
        self.connect(server)
        text = self.wait_for(server.read_log, lambda found: "login ok" in found)
        self.assertIn("[ACCESS] ", text)
        self.assertIn("login ok", text)
        self.assertIn("login ok", self.wait_for(server.log_folder_text, lambda found: "login ok" in found))   # and the file

    def test_it_works_without_the_log_files(self):
        server = self.started(LOG_TO_STDERR="true", MAXIMUM_LOG_FILES=0)
        self.connect(server)
        self.assertIn("login ok", self.wait_for(server.read_log, lambda found: "login ok" in found))
        self.assertEqual(os.listdir(os.path.join(server.workdir, "log")), [])

    def test_off_by_default(self):
        server = self.started(MAXIMUM_LOG_FILES=1)
        self.connect(server)
        self.wait_for(server.log_folder_text, lambda found: "login ok" in found)
        self.assertNotIn("login ok", server.read_log())

    def test_a_fatal_error_is_written_once_on_stderr(self):
        blocker = socket.socket()
        self.addCleanup(blocker.close)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("0.0.0.0", self.server_port))
        blocker.listen(1)
        server = self.make(LOG_TO_STDERR="true", MAXIMUM_LOG_FILES=1)
        self.assertEqual(server.run_until_exit(check_port=False), 1)
        self.assertEqual(server.read_log().count("[FATAL] Can not listen on port"), 1)


if __name__ == "__main__":
    unittest.main()
