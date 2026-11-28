"""What is not right in the configuration, and some small fixes.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_configuration_checks.py -v
Environment overrides: UFTP_BIN, UFTP_CONFIGURATION_PORT (default 2365).
"""

import grp
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN, HOST  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402
from test_review_findings import other_owner  # noqa: E402

PORT = int(os.environ.get("UFTP_CONFIGURATION_PORT", "2365"))
NUMBERS = ("MAXIMUM_ALLOWED_FTP_CONNECTION", "FTP_PORT", "IDLE_MAX_TIMEOUT", "LOGIN_TIMEOUT", "MAX_CONNECTION_NUMBER_PER_IP", "MAX_CONNECTION_PER_ACCOUNT",
           "MAX_CONNECTION_RATE_PER_IP", "MAX_CONNECTION_TRY_PER_IP", "MAXIMUM_LOG_FILES", "MIN_FREE_SPACE_MB", "SHUTDOWN_GRACE_SECONDS", "HASH_MAX_SIZE_MB",
           "AUTH_HOOK_TIMEOUT_SECONDS", "AUTH_HOOK_MAX_PARALLEL", "SITE_COMMAND_TIMEOUT_SECONDS", "SITE_COMMAND_MAX_OUTPUT_MB", "SITE_COMMAND_MAX_PARALLEL",
           "RANDOM_PORT_START", "RANDOM_PORT_END", "MAX_CONNECTION_PER_ACCOUNT_0")


class ModeServer(UFTPTestServer):
    """config_mode: the mode of uftpd.cfg."""

    config_mode = 0o600

    def _spawn(self, check_port=True):
        real = subprocess.Popen

        def popen(*args, **options):
            if not isinstance(args[0], list) or args[0][0] == self.binary:
                os.chmod(os.path.join(self.workdir, "uftpd.cfg"), self.config_mode)
            return real(*args, **options)

        subprocess.Popen = popen
        try:
            super()._spawn(check_port)
        finally:
            subprocess.Popen = real


class Case(unittest.TestCase):
    def start(self, mode=0o600, **config):
        server = ModeServer(port=PORT, extra_config=dict({"MAXIMUM_LOG_FILES": 2}, **config))
        server.config_mode = mode
        self.addCleanup(server.stop)
        server.start()
        return server

    def warnings(self, server):
        time.sleep(0.3)
        return [l for l in server.log_folder_text().splitlines() if "Configuration: " in l]

    def client(self, server, user=None, password=None, **options):
        c = FtpControl(server.port, user or server.user, password or server.password, timeout=15, **options)
        self.addCleanup(c.close)
        return c


class NumberTests(Case):
    def test_what_is_not_a_number_stops_the_server(self):
        for name in NUMBERS:
            for value in ("abc", "10MB", "1.5", "-", "0x10", "99999999999999999999"):
                with self.subTest(name=name, value=value):
                    server = UFTPTestServer(port=PORT, extra_config={name: value})
                    try:
                        self.assertNotEqual(server.run_until_exit(), 0)
                        self.assertIn(name, server.read_log())
                    finally:
                        server.stop()

    def test_ftp_port_must_be_between_1_and_65535(self):
        for value in ("0", "-1", "65536", "70000"):
            with self.subTest(value=value):
                server = UFTPTestServer(port=PORT, extra_config={"FTP_PORT": value})
                try:
                    self.assertNotEqual(server.run_until_exit(), 0)
                    self.assertIn("FTP_PORT must be between 1 and 65535", server.read_log())
                finally:
                    server.stop()

    def test_negative_idle_timeout_stops_the_server(self):
        server = UFTPTestServer(port=PORT, extra_config={"IDLE_MAX_TIMEOUT": "-1"})
        try:
            self.assertNotEqual(server.run_until_exit(), 0)
            self.assertIn("IDLE_MAX_TIMEOUT must be 0 or more", server.read_log())
        finally:
            server.stop()

    def test_negative_minimum_free_space_stops_the_server(self):
        server = UFTPTestServer(port=PORT, extra_config={"MIN_FREE_SPACE_MB": "-1"})
        try:
            self.assertNotEqual(server.run_until_exit(), 0)
            self.assertIn("MIN_FREE_SPACE_MB must be 0 or more", server.read_log())
        finally:
            server.stop()

    def test_negative_maximum_log_files_stops_the_server(self):
        server = UFTPTestServer(port=PORT, extra_config={"MAXIMUM_LOG_FILES": "-1"})
        try:
            self.assertNotEqual(server.run_until_exit(), 0)
            self.assertIn("MAXIMUM_LOG_FILES must be 0 or more", server.read_log())
        finally:
            server.stop()

    def test_negative_connection_limits_stop_the_server(self):
        names = ("MAX_CONNECTION_NUMBER_PER_IP", "MAX_CONNECTION_PER_ACCOUNT", "MAX_CONNECTION_RATE_PER_IP",
                 "MAX_CONNECTION_TRY_PER_IP", "MAX_CONNECTION_PER_ACCOUNT_0")
        for name in names:
            with self.subTest(name=name):
                server = UFTPTestServer(port=PORT, extra_config={name: "-1"})
                try:
                    self.assertNotEqual(server.run_until_exit(), 0)
                    self.assertIn(name + " must be 0 or more", server.read_log())
                finally:
                    server.stop()

    def test_invalid_boolean_values_stop_the_server(self):
        names = ("DAEMON_MODE", "SINGLE_INSTANCE", "RESPAWN_PROCESS", "PASV_PROMISCUOUS", "ENABLE_PAM_AUTH",
                 "FORCE_TLS", "TLS_REQUIRE_SESSION_REUSE", "SYSLOG_ENABLED", "LOG_TO_STDERR")
        for name in names:
            with self.subTest(name=name):
                server = UFTPTestServer(port=PORT, extra_config={name: "tru"})
                try:
                    self.assertNotEqual(server.run_until_exit(), 0)
                    self.assertIn(name + " must be true or false", server.read_log())
                finally:
                    server.stop()

    def test_numbers_as_people_write_them(self):
        server = self.start(IDLE_MAX_TIMEOUT="330 # seconds", LOGIN_TIMEOUT='"60"', MAX_CONNECTION_PER_ACCOUNT="+5", MIN_FREE_SPACE_MB="007", SHUTDOWN_GRACE_SECONDS="-1")
        self.assertEqual(self.client(server).cmd("NOOP")[0], 200)


class WarningTests(Case):
    def test_a_configuration_that_is_right_says_nothing(self):
        self.assertEqual(self.warnings(self.start()), [])

    def test_the_sample_configuration_has_no_unknown_option(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "uftpd.cfg")) as f:
            names = set(re.findall(r"(?m)^#? ?([A-Z][A-Z_]{3,}(?:_\d+)?) *=", f.read()))
        self.assertGreater(len(names), 40)
        config = {n: None for n in names}
        text = "".join("%s = 1\n" % n for n in sorted(names))
        work = tempfile.mkdtemp(prefix="uftp-sample-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "library", "configRead.c")
        with open(source) as f:
            code = f.read()
        options = code[code.index("static const char *const options[]"):code.index("if (onlyUsers)")]
        user_options = code[code.index("static const char *const ofAUser[]"):code.index("static int isKnownParameter")]
        for name in config:
            base = re.sub(r"_\d+$", "", name)
            self.assertTrue('"%s"' % name in options or '"%s"' % base in options or
                            '"%s"' % name in user_options or '"%s"' % base in user_options or
                            name.startswith("SITE_COMMAND_"), name)
        self.assertTrue(text)

    def test_names_that_are_not_options(self):
        server = self.start(PERMISSION_0="download", IDLE_TIMEOUT="5", USER_x="y", PASSWORT_0="my-secret")
        lines = "\n".join(self.warnings(server))
        for name in ("PERMISSION_0", "IDLE_TIMEOUT", "USER_x", "PASSWORT_0"):
            self.assertIn(name + " in ", lines)
        self.assertNotIn("my-secret", lines)
        self.assertEqual(len(self.warnings(server)), 4)

    def test_the_same_option_twice(self):
        class Twice(ModeServer):
            def _config_text(self):
                return super()._config_text() + "LOGIN_TIMEOUT = 10\nLOGIN_TIMEOUT = 20\n"
        server = Twice(port=PORT, extra_config={"MAXIMUM_LOG_FILES": 2})
        self.addCleanup(server.stop)
        server.start()
        self.assertEqual([1 for l in self.warnings(server) if "LOGIN_TIMEOUT is more than once" in l], [1])

    def test_an_option_of_the_server_in_the_users_file(self):
        work = tempfile.mkdtemp(prefix="uftp-users-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        path = os.path.join(work, "users.cfg")
        with open(path, "w") as f:
            f.write("USER_0 = u\nPASSWORD_0 = p\nHOME_0 = /tmp/\nFORCE_TLS = true\n")
        os.chmod(path, 0o620)
        lines = "\n".join(self.warnings(self.start(USERS_FILE=path)))
        self.assertIn("FORCE_TLS in ", lines)
        self.assertIn("can be changed by its group", lines)

    def test_who_can_change_or_read_the_configuration(self):
        for mode, wanted in ((0o600, ()), (0o640, ()), (0o660, ("changed by its group",)), (0o644, ("read by everybody",)),
                             (0o666, ("changed by everybody", "read by everybody"))):
            with self.subTest(mode=oct(mode)):
                server = self.start(mode)
                lines = self.warnings(server)
                self.assertEqual(len(lines), len(wanted), lines)
                for text in wanted:
                    self.assertIn(text, "\n".join(lines))
                server.stop()

    def test_who_can_change_a_program(self):
        work = tempfile.mkdtemp(prefix="uftp-programs-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        program = os.path.join(work, "p.sh")
        with open(program, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        for file_mode, folder_mode, wanted in ((0o755, 0o755, None), (0o775, 0o755, "changed by its group"), (0o755, 0o775, "replace the program")):
            os.chmod(program, file_mode)
            os.chmod(work, folder_mode)
            for option in ("AUTH_HOOK", "SITE_COMMAND_x"):
                with self.subTest(option=option, file=oct(file_mode), folder=oct(folder_mode)):
                    server = self.start(**{option: program})                    # it starts all the same
                    lines = self.warnings(server)
                    self.assertEqual(len(lines), 0 if wanted is None else 1, lines)
                    if wanted:
                        self.assertIn(option, lines[0])
                        self.assertIn(wanted, lines[0])
                    server.stop()


class PassivePortExhaustionTests(Case):
    def test_passive_selection_finds_the_only_free_port(self):
        with socket.socket() as occupied:
            occupied.bind(("0.0.0.0", 0))
            occupied.listen(1)
            occupied_port = occupied.getsockname()[1]
            for port in (occupied_port + 1, occupied_port - 1):
                if not 1024 <= port <= 65535 or PORT in (occupied_port, port):
                    continue
                with socket.socket() as available:
                    try:
                        available.bind(("0.0.0.0", port))
                    except OSError:
                        continue
                    server = self.start(RANDOM_PORT_START=min(port, occupied_port),
                                        RANDOM_PORT_END=max(port, occupied_port))
                break
            else:
                self.skipTest("no free port next to the occupied port")

            client = self.client(server)
            for _ in range(32):
                code, reply = client.cmd("EPSV")
                self.assertEqual(code, 229, reply)
                self.assertIn(f"|||{port}|", reply)

    def test_exhausted_passive_port_range_returns_425_and_keeps_control_connection(self):
        with socket.socket() as occupied:
            occupied.bind(("0.0.0.0", 0))
            occupied.listen(1)
            port = occupied.getsockname()[1]
            server = self.start(RANDOM_PORT_START=port, RANDOM_PORT_END=port)
            client = self.client(server)

            for command in ("PASV", "EPSV"):
                with self.subTest(command=command):
                    code, reply = client.cmd(command)
                    self.assertEqual(code, 425, reply)
                    self.assertEqual(client.cmd("NOOP")[0], 200)


class RelativePathTests(unittest.TestCase):
    def test_daemon_mode_with_relative_paths(self):
        work = tempfile.mkdtemp(prefix="uftp-relative-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        for name in ("home", "logs"):
            os.mkdir(os.path.join(work, name))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(work, "key.pem"), "-out",
                        os.path.join(work, "cert.pem"), "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
        with open(os.path.join(work, "uftpd.cfg"), "w") as f:
            f.write("FTP_PORT = %d\nDAEMON_MODE = true\nRESPAWN_PROCESS = false\nSINGLE_INSTANCE = false\nLOG_FOLDER = ./logs/\nMAXIMUM_LOG_FILES = 2\n"
                    "XFERLOG_FILE = xfer.log\nRANDOM_PORT_START = 40000\nRANDOM_PORT_END = 40500\nSHUTDOWN_GRACE_SECONDS = 0\n"
                    "USER_0 = u\nPASSWORD_0 = p\nHOME_0 = home/\n" % (PORT + 1))
        subprocess.run([os.path.abspath(DEFAULT_BIN)], cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        try:
            deadline = time.monotonic() + 8
            while True:
                try:
                    c = FtpControl(PORT + 1, "u", "p", timeout=5)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        self.fail("the daemon did not start")
                    time.sleep(0.2)
            self.assertEqual(c.upload("STOR f", c.pasv(), b"abc"), 226)
            c.close()
            self.assertTrue(os.path.exists(os.path.join(work, "home", "f")))
            self.assertTrue(os.path.exists(os.path.join(work, "xfer.log")))
        finally:
            for pid in filter(str.isdigit, os.listdir("/proc")):
                try:
                    with open("/proc/%s/environ" % pid, "rb") as f:
                        mine = ("PWD=%s\0" % work).encode() in b"\0" + f.read()
                    with open("/proc/%s/net/tcp6" % pid) as f:
                        pass
                    if mine or os.readlink("/proc/%s/exe" % pid).split(" ")[0] == os.path.realpath(DEFAULT_BIN) and os.readlink("/proc/%s/cwd" % pid) == "/":
                        os.kill(int(pid), signal.SIGKILL)
                except OSError:
                    pass


class SmallFixesTests(Case):
    def test_a_quote_that_is_not_closed_ends_with_its_line(self):
        class Quote(ModeServer):
            def _config_text(self):
                return 'LOGIN_TIMEOUT = "60\nPASSWORD_0 = a b\n' + super()._config_text()
        server = Quote(port=PORT, extra_config={"PASSWORD_0": None})
        self.addCleanup(server.stop)
        server.start()
        self.client(server, password="ab")                       # the space does not count: the value has no quotes

    def test_a_slow_listing_is_not_idle(self):
        server = ModeServer(port=PORT, idle_timeout=3)
        self.addCleanup(server.stop)
        server.start()
        os.mkdir(os.path.join(server.home, "d"))
        for i in range(30000):
            os.close(os.open(os.path.join(server.home, "d", "%06d" % i + "x" * 150), os.O_CREAT | os.O_WRONLY))
        c = self.client(server)
        data = c.pasv()
        self.assertEqual(c.cmd("LIST d")[0], 150)
        end = time.monotonic() + 9                              # three times the limit
        size = 0
        while True:
            part = data.recv(65536)
            if not part:
                break
            size += len(part)
            if time.monotonic() < end:
                time.sleep(0.12)
        self.assertEqual(c.read_reply()[0], 226)
        self.assertGreater(size, 30000 * 150)

    def test_many_passive_ports_at_the_same_moment_are_all_different(self):
        server = ModeServer(port=PORT, max_connections=60, max_per_ip=60, extra_config={"RANDOM_PORT_START": 41000, "RANDOM_PORT_END": 41150})
        self.addCleanup(server.stop)
        server.start()
        clients = [self.client(server) for _ in range(30)]
        for _ in range(8):
            ports = []

            def ask(c):
                ports.append(int(re.search(r"\|\|\|(\d+)\|", c.cmd("EPSV")[1]).group(1)))

            threads = [threading.Thread(target=ask, args=(c,)) for c in clients]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(set(ports)), len(clients), sorted(ports))

    def test_long_names_are_different_users(self):
        work = tempfile.mkdtemp(prefix="uftp-names-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        program = os.path.join(work, "p.sh")
        with open(program, "w") as f:
            f.write('#!/bin/sh\nprintf %s "$UFTP_USER" | wc -c\nsleep 3\n')
        os.chmod(program, 0o755)
        one, two = "n" * 200 + "1", "n" * 200 + "2"
        server = ModeServer(port=PORT, users=[(one, "pw"), (two, "pw")],
                            extra_config={"SITE_COMMAND_x": program, "PERMISSIONS_0": "all,run", "PERMISSIONS_1": "all,run"})
        self.addCleanup(server.stop)
        server.start()
        a, b = self.client(server, one, "pw"), self.client(server, two, "pw")
        self.assertIn(a.cmd("SITE RUN x")[0], (200, 250))
        self.assertIn(b.cmd("SITE RUN x")[0], (200, 250))
        self.assertEqual(a.cmd("SITE RUN x")[0], 550)            # one job for each user
        self.assertIn("Job 1 ", a.cmd("SITE STATUS")[1])
        self.assertNotIn("Job 2 ", a.cmd("SITE STATUS")[1])
        self.assertIn("Job 2 ", b.cmd("SITE STATUS")[1])
        time.sleep(4)
        with open(os.path.join(server.home, "uftp-job-1.out")) as f:
            self.assertEqual(f.read().strip(), "201")

    def test_a_password_too_long_for_the_hash(self):
        for length, code in ((254, 0), (255, 1), (300, 1)):
            result = subprocess.run([DEFAULT_BIN, "--hash-password", "--iterations", "1"], input="x" * length + "\n", capture_output=True, text=True, timeout=10)
            if "OpenSSL" in result.stderr:
                self.skipTest("no OpenSSL in this build")
            self.assertEqual(result.returncode, code, (length, result.stderr))


@unittest.skipIf(other_owner() is None or os.geteuid() == 0, "needs a normal account and another one")
class MlsdTests(Case):
    def test_delete_and_rename_need_the_directory(self):
        owner = other_owner()
        server = self.start(USER_NAME_OWNER_0=owner[0], GROUP_NAME_OWNER_0=owner[1])
        c = self.client(server)
        for mode, wanted in ((0o755, False), (0o777, True)):
            path = os.path.join(server.home, "d%o" % mode)
            os.mkdir(path)
            os.chmod(path, mode)
            open(os.path.join(path, "f"), "w").close()
            os.chmod(os.path.join(path, "f"), 0o666)
            listing = c.download("MLSD /d%o" % mode, c.pasv())[1].decode()
            single = c.cmd("MLST /d%o/f" % mode)[1]
            for text in (listing, single):
                perm = re.search(r"perm=([a-z]*);", text).group(1)
                self.assertEqual(("d" in perm, "f" in perm, "w" in perm), (wanted, wanted, True), text)


if __name__ == "__main__":
    unittest.main()
