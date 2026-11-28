"""HEALTH_PORT: liveness, readiness and metrics.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_health.py -v
Environment overrides: UFTP_BIN, UFTP_HEALTH_TEST_PORT (default 2450; the pages are on the next one).
"""

import http.client
import os
import re
import shutil
import signal
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_HEALTH_TEST_PORT", "2450"))
PAGES = PORT + 1


def page(path, method="GET", address=HOST):
    c = http.client.HTTPConnection(address, PAGES, timeout=8)
    try:
        c.request(method, path)
        r = c.getresponse()
        return r.status, r.read().decode(), dict(r.getheaders())
    finally:
        c.close()


def raw(data, wait=8):
    with socket.create_connection((HOST, PAGES), timeout=wait) as s:
        s.sendall(data)
        answer = b""
        try:
            while True:
                part = s.recv(65536)
                if not part:
                    break
                answer += part
        except ConnectionResetError:
            pass
    return answer


def metrics():
    values = {}
    for line in page("/metrics")[1].splitlines():
        if not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            values[name] = float(value)
    return values


class HealthCase(unittest.TestCase):
    def start(self, users=None, max_connections=20, **config):
        server = UFTPTestServer(port=PORT, users=users, max_connections=max_connections, max_per_ip=config.pop("max_per_ip", 20),
                                extra_config=dict({"HEALTH_PORT": PAGES, "MAX_CONNECTION_TRY_PER_IP": 0}, **config))
        self.addCleanup(server.stop)
        server.start()
        return server

    def client(self, server):
        c = FtpControl(PORT, server.user, server.password, timeout=20)
        self.addCleanup(c.close)
        return c

    def until(self, check, seconds=5):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.1)
        self.assertTrue(check())


class PagesTests(HealthCase):
    def test_off_by_default(self):
        server = UFTPTestServer(port=PORT)
        self.addCleanup(server.stop)
        server.start()
        with self.assertRaises(OSError):
            page("/livez")

    def test_the_pages(self):
        self.start()
        for path in ("/livez", "/readyz"):
            status, body, headers = page(path)
            self.assertEqual((status, body), (200, "ok\n"))
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(page(path + "?x=1")[0], 200)
            status, body, headers = page(path, "HEAD")
            self.assertEqual((status, body, headers["Content-Length"]), (200, "", "3"))
        self.assertEqual(page("/")[0], 404)
        self.assertEqual(page("/metrics/x")[0], 404)
        status, _, headers = page("/livez", "POST")
        self.assertEqual((status, headers["Allow"]), (405, "GET, HEAD"))

    def test_only_this_host_by_default(self):
        self.start()
        with open("/proc/net/tcp") as f:
            listening = [line.split()[1] for line in f if line.split()[3] == "0A"]
        self.assertIn("0100007F:%04X" % PAGES, listening)

    def test_ipv6(self):
        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        self.start(HEALTH_LISTEN_ADDRESS="::1")
        self.assertEqual(page("/livez", address="::1")[0], 200)

    def test_an_address_of_the_network_is_a_warning(self):
        server = self.start(HEALTH_LISTEN_ADDRESS="0.0.0.0", MAXIMUM_LOG_FILES=2)
        self.assertEqual(page("/livez")[0], 200)
        self.assertIn("HEALTH_LISTEN_ADDRESS is not an address of this host only", server.log_folder_text())

    def test_a_configuration_that_is_not_valid_stops_the_server(self):
        for config in ({"HEALTH_PORT": 70000}, {"HEALTH_PORT": -1}, {"HEALTH_PORT": "x"}, {"HEALTH_PORT": PAGES, "HEALTH_LISTEN_ADDRESS": "localhost.example"},
                       {"HEALTH_PORT": PAGES, "HEALTH_LISTEN_ADDRESS": "192.0.2.1"}, {"HEALTH_PORT": PORT, "HEALTH_LISTEN_ADDRESS": "127.0.0.1", "SERVER": None}):
            with self.subTest(config=config):
                server = UFTPTestServer(port=PORT, extra_config=config)
                self.addCleanup(server.stop)
                if config.get("HEALTH_PORT") == PORT:
                    continue                                    # the port of the clients has SO_REUSEPORT
                self.assertNotEqual(server.run_until_exit(), 0)
                server.stop()

    def test_the_port_is_taken(self):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((HOST, PAGES))
            s.listen(1)
            server = UFTPTestServer(port=PORT, extra_config={"HEALTH_PORT": PAGES})
            self.addCleanup(server.stop)
            self.assertNotEqual(server.run_until_exit(), 0)
            self.assertIn("HEALTH_PORT", server.read_log())


class ReadyTests(HealthCase):
    def test_a_home_that_goes_away(self):
        server = self.start()
        os.rename(server.home, server.home + ".away")
        status, body, _ = page("/readyz")
        self.assertEqual(status, 503)
        self.assertNotIn("/", body)
        self.assertEqual(page("/livez")[0], 200)
        os.rename(server.home + ".away", server.home)
        self.assertEqual(page("/readyz")[0], 200)

    def test_one_home_of_two(self):
        server = self.start(users=[("one", "pw1"), ("two", "pw2")], HOME_1="{workdir}/missing")
        self.assertEqual(page("/readyz")[0], 200)
        os.rename(server.home, server.home + ".away")
        self.assertEqual(page("/readyz")[0], 503)

    def test_the_log_folder(self):
        server = self.start(MAXIMUM_LOG_FILES=2)
        self.assertEqual(page("/readyz")[0], 200)
        shutil.move(os.path.join(server.workdir, "log"), os.path.join(server.workdir, "log.away"))
        self.assertEqual(page("/readyz")[0], 503)

    def test_while_it_is_stopping(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=20)
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(200 << 20)
        c = self.client(server)
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        server.process.send_signal(signal.SIGTERM)
        time.sleep(0.5)
        self.assertEqual(page("/readyz")[:2], (503, "stopping\n"))
        self.assertEqual(page("/livez")[0], 200)
        data.close()
        self.assertEqual(server.process.wait(10), 0)

    def test_the_control_loop_is_not_needed_for_the_answer(self):
        """The pages are of a thread of their own: a client of them that says nothing does not stop the FTP ones, nor the other way round."""
        server = self.start()
        silent = [socket.create_connection((HOST, PAGES), timeout=10) for _ in range(40)]
        c = self.client(server)
        start = time.monotonic()
        for _ in range(20):
            self.assertEqual(c.cmd("NOOP")[0], 200)
            self.assertEqual(page("/livez")[0], 200)
        self.assertLess(time.monotonic() - start, 2)
        for s in silent:
            self.assertEqual(s.recv(10), b"")                   # closed: pushed out, or after the deadline
            s.close()


class MetricsTests(HealthCase):
    def test_the_format(self):
        self.start()
        status, text, headers = page("/metrics")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/plain; version=0.0.4"))
        self.assertTrue(text.endswith("\n"))
        declared = set()
        for line in text.splitlines():
            m = re.match(r"# TYPE (\w+) (gauge|counter)$", line)
            if m:
                self.assertNotIn(m.group(1), declared)
                declared.add(m.group(1))
            elif not line.startswith("# HELP "):
                m = re.match(r'(\w+)(\{\w+="[^"]*"(,\w+="[^"]*")*\})? -?\d+$', line)
                self.assertTrue(m, line)
                self.assertIn(m.group(1), declared)
        self.assertGreater(len(declared), 10)

    def test_connections_and_logins(self):
        server = self.start(max_per_ip=3)
        before = metrics()
        a, b = self.client(server), self.client(server)
        bad = FtpControl(PORT, login=False)
        self.assertEqual(bad.cmd("USER " + server.user)[0], 331)
        self.assertEqual(bad.cmd("PASS no")[0], 530)
        with self.assertRaises((AssertionError, OSError, EOFError)):
            FtpControl(PORT, server.user, server.password)               # the fourth of this address
        self.until(lambda: metrics()["uftp_sessions"] == 2)
        now = metrics()
        self.assertEqual(now["uftp_connections"], 3)
        self.assertEqual(now["uftp_connections_max"], 20)
        for name, more in (('uftp_connections_total{result="accepted"}', 3), ('uftp_connections_total{result="refused"}', 1),
                           ('uftp_logins_total{result="ok"}', 2), ('uftp_logins_total{result="failed"}', 1)):
            self.assertEqual(now[name] - before[name], more, name)
        for c in (a, b, bad):
            c.close()
        self.until(lambda: metrics()["uftp_connections"] == 0)
        self.assertEqual(metrics()["uftp_sessions"], 0)

    def test_transfers(self):
        server = self.start()
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(200 << 20)
        c = self.client(server)
        self.assertEqual(c.upload("STOR up", c.pasv(), b"x" * 1000), 226)
        self.assertEqual(c.download("RETR up", c.pasv()), (226, b"x" * 1000))
        data = c.pasv()
        self.assertEqual(c.cmd("RETR big")[0], 150)
        self.until(lambda: metrics()["uftp_transfers_active"] == 1)
        data.close()
        self.assertEqual(c.read_reply()[0], 426)
        now = metrics()
        self.assertEqual(now['uftp_transfers_total{direction="upload",result="ok"}'], 1)
        self.assertEqual(now['uftp_transfers_total{direction="download",result="ok"}'], 1)
        self.assertEqual(now['uftp_transfers_total{direction="download",result="failed"}'], 1)
        self.assertEqual(now['uftp_transfer_bytes_total{direction="upload"}'], 1000)
        self.assertGreaterEqual(now['uftp_transfer_bytes_total{direction="download"}'], 1000)
        self.until(lambda: metrics()["uftp_transfers_active"] == 0)

    def test_nothing_private(self):
        server = self.start()
        c = self.client(server)
        c.upload("STOR secret-name", c.pasv(), b"x")
        text = page("/metrics")[1] + page("/readyz")[1] + page("/nothing")[1]
        for word in (server.user, "secret-name", server.home, "127.0.0.1"):
            self.assertNotIn(word, text)

    def test_the_certificate(self):
        server = self.start()
        c = FtpControl(PORT, login=False)
        code = c.cmd("AUTH TLS")[0]
        c.close()
        values = metrics()
        if code != 234:
            self.assertNotIn("uftp_tls_certificate_not_after_seconds", values)
        else:
            self.assertAlmostEqual(values["uftp_tls_certificate_not_after_seconds"], time.time() + 86400, delta=600)
        self.assertTrue(server.is_running())

    def test_the_time(self):
        self.start()
        values = metrics()
        self.assertLess(abs(values["uftp_start_time_seconds"] - time.time()), 10)
        self.assertLess(values["uftp_control_loop_age_seconds"], 12)


class HostileTests(HealthCase):
    def test_requests_that_are_not_valid(self):
        server = self.start()
        for data, code in ((b"\r\n\r\n", b"400"), (b"GET /livez\r\n\r\n", b"400"), (b"GET /livez HTTQ/1.1\r\n\r\n", b"400"), (b"x" * 4000, b"431"),
                           (b"GET /" + b"a" * 1000 + b" HTTP/1.1\r\n\r\n", b"400"), (b"GET /livez HTTP/1.0\n\n", b"200"),
                           (b"GET /%s%n HTTP/1.1\r\n\r\n", b"404"), (b"\xff\xfe" * 100 + b"\r\n\r\n", b"400"),
                           (b"GET /livez HTTP/1.1\r\nA: " + b"b" * 1500 + b"\r\n\r\n", b"200")):
            answer = raw(data)
            if not (code == b"431" and answer == b""):           # too long: the reset can arrive before the answer
                self.assertEqual(answer.split()[1], code, (data[:40], answer[:60]))
        self.assertTrue(server.is_running())

    def test_nul_bytes(self):
        server = self.start()
        raw(b"GET /livez\0 HTTP/1.1\r\n\r\n")
        raw(b"\0" * 3000)
        self.assertEqual(page("/livez")[0], 200)
        self.assertTrue(server.is_running())

    def test_a_byte_at_a_time(self):
        self.start()
        with socket.create_connection((HOST, PAGES), timeout=8) as s:
            for byte in b"GET /livez HTTP/1.1\r\n\r\n":
                s.sendall(bytes([byte]))
                time.sleep(0.01)
            self.assertIn(b" 200 ", s.recv(1000))

    def test_the_deadline(self):
        self.start()
        with socket.create_connection((HOST, PAGES), timeout=10) as s:
            start = time.monotonic()
            s.sendall(b"GET /livez")
            self.assertEqual(s.recv(10), b"")
            self.assertLess(time.monotonic() - start, 5)

    def test_many_at_once(self):
        server = self.start()
        good, errors = [], []

        def work():
            for _ in range(40):
                try:
                    good.append(page("/metrics")[0])
                except (OSError, http.client.HTTPException) as e:
                    errors.append(repr(e))

        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(set(good), {200})
        self.assertEqual(errors, [])
        self.assertTrue(server.is_running())
        time.sleep(0.5)
        self.assertLess(len(os.listdir("/proc/%d/fd" % server.process.pid)), 12)


class SupervisorTests(HealthCase):
    def test_after_a_restart(self):
        server = self.start(RESPAWN_PROCESS="true")
        with open("/proc/{0}/task/{0}/children".format(server.process.pid)) as f:
            child = int(f.read().split()[0])
        os.kill(child, signal.SIGKILL)

        def back():
            try:
                return page("/livez")[0] == 200
            except OSError:
                return False

        time.sleep(0.2)
        self.until(back)


if __name__ == "__main__":
    unittest.main()
