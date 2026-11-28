"""Log off means silent: with MAXIMUM_LOG_FILES = 0 (and no SYSLOG_ENABLED, no LOG_TO_STDERR, no XFERLOG_FILE) the server writes NOTHING in normal operation, for
devices that have no place to write: no log file, no start-up banner on standard output, no start-up or stop lines on standard error, no line from a failed login, an unknown
command, a listing of a file that went away, or a stop by SIGTERM. Only what says why the server stops goes to standard error: a FATAL line (a configuration
error, a port in use) and a crash report.

The same log with MAXIMUM_LOG_FILES > 0 still has all of them (checked here too).

Normally run through test/run_tests.sh. Standalone:  python3 test/test_silent_log.py -v
Environment overrides:  UFTP_BIN, UFTP_SILENT_PORT (default 2212)
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402
from test_server_resilience import built_with_tsan  # noqa: E402

# ThreadSanitizer exits with 66 after the (benign, known) races it reported, and writes its reports to a file here so that standard error is only the server's
CLEAN_EXIT = (0, 66) if built_with_tsan() else (0,)
PORT = int(os.environ.get("UFTP_SILENT_PORT", "2212"))
BIN = os.path.abspath(os.environ.get("UFTP_BIN", DEFAULT_BIN))


class Server:
    """A server started by hand, so that its standard output and standard error are captured as they are."""

    def __init__(self, log_files, extra=""):
        self.dir = tempfile.mkdtemp(prefix="uftp-silent-")
        self.home = os.path.join(self.dir, "home")
        self.logs = os.path.join(self.dir, "log")
        os.mkdir(self.home)
        os.chmod(self.home, 0o777)
        os.mkdir(self.logs)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=t",
                        "-keyout", f"{self.dir}/key.pem", "-out", f"{self.dir}/cert.pem"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(os.path.join(self.dir, "uftpd.cfg"), "w") as f:
            f.write(f"FTP_PORT = {PORT}\nSINGLE_INSTANCE = false\nDAEMON_MODE = false\nRESPAWN_PROCESS = false\nLOG_FOLDER = {self.logs}/\nMAXIMUM_LOG_FILES = {log_files}\n"
                    f"RANDOM_PORT_START = 41400\nRANDOM_PORT_END = 41420\nCERTIFICATE_PATH = {self.dir}/cert.pem\nPRIVATE_CERTIFICATE_PATH = {self.dir}/key.pem\n"
                    f"USER_0 = alice\nPASSWORD_0 = apw\nHOME_0 = {self.home}/\n{extra}")
        self.out = open(os.path.join(self.dir, "stdout.txt"), "wb")
        self.err = open(os.path.join(self.dir, "stderr.txt"), "wb")
        env = dict(os.environ)
        if built_with_tsan():
            env["TSAN_OPTIONS"] = f"log_path={self.dir}/tsan halt_on_error=0 report_signal_unsafe=0"
        self.process = subprocess.Popen([BIN], cwd=self.dir, stdout=self.out, stderr=self.err, start_new_session=True, env=env)

    def wait_ready(self):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                c = FtpControl(PORT, login=False, timeout=2)
                c.close()
                return
            except (OSError, EOFError):
                time.sleep(0.2)
        raise RuntimeError("the server did not start")

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def text(self, name):
        self.out.flush()
        self.err.flush()
        with open(os.path.join(self.dir, name), errors="replace") as f:
            return f.read()

    def cleanup(self):
        self.stop()
        self.out.close()
        self.err.close()
        shutil.rmtree(self.dir, ignore_errors=True)


class SilentLogTests(unittest.TestCase):
    def server(self, log_files, extra=""):
        s = Server(log_files, extra)
        self.addCleanup(s.cleanup)
        return s

    def session(self, s):
        """A normal day: a wrong password, a login, an upload, a download, an unknown command, a listing of a file that goes away, the end."""
        c = FtpControl(PORT, login=False, timeout=10)
        c.cmd("USER alice")
        self.assertEqual(c.cmd("PASS wrong")[0], 530)
        c.close()
        c = FtpControl(PORT, login=False, timeout=10)
        c.cmd("USER alice")
        self.assertEqual(c.cmd("PASS apw")[0], 230)
        self.assertEqual(c.upload("STOR a.txt", c.pasv(), b"hello"), 226)
        self.assertEqual(c.download("RETR a.txt", c.pasv())[0], 226)
        self.assertEqual(c.cmd("FOO")[0], 500)
        self.assertEqual(c.cmd("SIZE nothing-here")[0], 550)
        data = c.pasv()
        self.assertEqual(c.download("LIST", data)[0], 226)
        c.cmd("QUIT")
        c.close()

    def test_nothing_is_written_with_the_log_off(self):
        s = self.server(0)
        s.wait_ready()
        self.session(s)
        s.process.send_signal(signal.SIGTERM)
        self.assertIn(s.process.wait(10), CLEAN_EXIT)
        self.assertEqual(s.text("stdout.txt"), "", "something went to standard output")
        self.assertEqual(s.text("stderr.txt"), "", "something went to standard error")
        self.assertEqual(os.listdir(s.logs), [], "a file was made in the log folder")

    def test_no_writer_thread_with_the_log_off(self):
        s = self.server(0)
        s.wait_ready()
        self.session(s)
        with open(f"/proc/{s.process.pid}/status") as f:
            threads = int([l for l in f if l.startswith("Threads")][0].split()[1])
        # the control thread and the watchdog only (ThreadSanitizer adds a thread of its own)
        self.assertLessEqual(threads, 3 if built_with_tsan() else 2)

    def test_a_fatal_error_is_still_said_on_standard_error(self):
        s = self.server(0, extra="HASH_MAX_SIZE_MB = 10\nSITE_COMMAND_x = relative/path\n")      # a configuration error: the server stops
        status = s.process.wait(8)
        self.assertNotEqual(status, 0)
        self.assertIn("SITE_COMMAND_x", s.text("stderr.txt"))                 # why it stopped
        self.assertEqual(s.text("stdout.txt"), "")

    def test_a_fatal_line_is_still_written_on_standard_error(self):
        s = Server(0, extra="MAXIMUM_ALLOWED_FTP_CONNECTION = 0\n")        # a number out of range: a FATAL line and the server stops
        self.addCleanup(s.cleanup)
        self.assertNotEqual(s.process.wait(8), 0)
        self.assertIn("[FATAL]", s.text("stderr.txt"))
        self.assertEqual(s.text("stdout.txt"), "")

    def test_a_crash_report_is_kept(self):
        s = self.server(0)
        s.wait_ready()
        s.process.send_signal(signal.SIGSEGV)
        self.assertEqual(s.process.wait(8), -signal.SIGSEGV)
        self.assertIn("crashed", s.text("stderr.txt"))

    def test_with_the_log_on_everything_is_still_there(self):
        s = self.server(1)
        s.wait_ready()
        self.session(s)
        s.process.send_signal(signal.SIGTERM)
        self.assertIn(s.process.wait(10), CLEAN_EXIT)
        self.assertIn("Hello uFTP server", s.text("stdout.txt"))
        logs = [n for n in os.listdir(s.logs) if not os.path.islink(os.path.join(s.logs, n))]
        self.assertTrue(logs)
        with open(os.path.join(s.logs, logs[0])) as f:
            text = f.read()
        for expected in ("listening on port", "login failed", "Stopping", "Stopped"):
            self.assertIn(expected, text)

    def test_stderr_option_with_the_log_files_off_still_writes_there(self):
        s = self.server(0, extra="LOG_TO_STDERR = true\n")
        s.wait_ready()
        self.session(s)
        s.stop()
        self.assertIn("listening on port", s.text("stderr.txt"))
        self.assertEqual(os.listdir(s.logs), [])                               # no file


if __name__ == "__main__":
    unittest.main()
