"""Orderly stop: SIGTERM and SIGINT (and SIGUSR1, which the supervisor sends) stop the server without cutting the transfers in progress.

  SHUTDOWN_GRACE_SECONDS = 30   (default; 0 = stop at once, as before)

  The first SIGTERM or SIGINT: the server stops accepting connections, tells the clients that are not transferring (421) and closes them, lets the
  transfers in progress end, and exits with status 0 when none is left, or after SHUTDOWN_GRACE_SECONDS. A second SIGTERM or SIGINT stops it at once.
  With RESPAWN_PROCESS the supervisor passes the request on and then exits too (it does not restart the server).

Normally run through test/run_tests.sh. Standalone:  python3 test/test_orderly_stop.py -v
Environment overrides:  UFTP_BIN, UFTP_STOP_PORT (default 2200)
"""
import os
import signal
import socket
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402
from test_server_resilience import built_with_tsan  # noqa: E402

# ThreadSanitizer makes the process exit with 66 after it has reported the (benign, known) races it saw
CLEAN_EXIT = (0, 66) if built_with_tsan() else (0,)

PORT = int(os.environ.get("UFTP_STOP_PORT", "2200"))
KB = 1024


def payload(size):
    return bytes((i * 29 + 3) & 0xFF for i in range(size))


class OrderlyStopTests(unittest.TestCase):

    def start(self, **config):
        extra = {"MAXIMUM_LOG_FILES": 1, "MAX_DOWNLOAD_SPEED": 100, "MAX_UPLOAD_SPEED": 100}      # 100 KB/s: a transfer of 300 KB takes 3 s
        extra.update(config)
        server = UFTPTestServer(port=PORT, idle_timeout=60, extra_config={k: v for k, v in extra.items()})
        self.addCleanup(server.stop)
        try:
            server.start()
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))
        return server

    def put_file(self, server, name, content):
        path = os.path.join(server.home, name)
        with open(path, "wb") as f:
            f.write(content)
        os.chmod(path, 0o666)

    def begin_download(self, server, name):
        """A download that has started: (control connection, data socket)."""
        c = FtpControl(PORT, server.user, server.password, timeout=30)
        self.addCleanup(c.close)
        data = c.pasv()
        c.send(f"RETR {name}")
        self.assertEqual(c.read_reply()[0], 150)
        return c, data

    def finish_download(self, c, data):
        chunks = []
        while True:
            chunk = data.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        data.close()
        return c.read_reply()[0], b"".join(chunks)

    def wait_exit(self, server, timeout):
        start = time.monotonic()
        status = server.process.wait(timeout)
        return status, time.monotonic() - start

    # ---------------------------------------------------------------------------------
    def test_an_idle_server_stops_at_once_with_status_zero(self):
        server = self.start()
        os.kill(server.process.pid, signal.SIGTERM)
        status, took = self.wait_exit(server, 5)
        self.assertIn(status, CLEAN_EXIT)
        self.assertLess(took, 2.0)

    def test_sigint_stops_in_order_too(self):
        server = self.start()
        os.kill(server.process.pid, signal.SIGINT)
        self.assertIn(self.wait_exit(server, 5)[0], CLEAN_EXIT)

    def test_the_transfer_in_progress_ends_and_the_data_is_whole(self):
        server = self.start()
        content = payload(300 * KB)
        self.put_file(server, "a.bin", content)
        c, data = self.begin_download(server, "a.bin")
        idle = FtpControl(PORT, server.user, server.password, timeout=10)
        self.addCleanup(idle.close)
        os.kill(server.process.pid, signal.SIGTERM)
        time.sleep(0.5)
        # nobody connects any more...
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", PORT), timeout=2).close()
        # ...the client that is not transferring is told and closed...
        self.assertEqual(idle.read_reply()[0], 421)
        # ...and the download goes on to the end
        code, got = self.finish_download(c, data)
        self.assertEqual((code, got == content), (226, True))
        status, took = self.wait_exit(server, 10)
        self.assertIn(status, CLEAN_EXIT)

    def test_the_server_waits_for_the_transfer_not_for_the_whole_grace(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=30)
        content = payload(300 * KB)
        self.put_file(server, "a.bin", content)
        c, data = self.begin_download(server, "a.bin")
        start = time.monotonic()
        os.kill(server.process.pid, signal.SIGTERM)
        code, got = self.finish_download(c, data)
        status, _ = self.wait_exit(server, 10)
        self.assertIn(status, CLEAN_EXIT)
        self.assertLess(time.monotonic() - start, 8.0)            # about 3 s of transfer, not 30

    def test_an_upload_in_progress_ends_too(self):
        server = self.start()
        content = payload(250 * KB)
        c = FtpControl(PORT, server.user, server.password, timeout=30)
        self.addCleanup(c.close)
        data = c.pasv()
        c.send("STOR up.bin")
        self.assertEqual(c.read_reply()[0], 150)
        os.kill(server.process.pid, signal.SIGTERM)
        data.sendall(content)
        data.close()
        self.assertEqual(c.read_reply()[0], 226)
        self.assertIn(self.wait_exit(server, 10)[0], CLEAN_EXIT)
        with open(os.path.join(server.home, "up.bin"), "rb") as f:
            self.assertEqual(f.read(), content)

    def test_the_grace_time_ends_a_long_transfer(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=1, MAX_DOWNLOAD_SPEED=50)
        self.put_file(server, "a.bin", payload(600 * KB))           # 12 s at 50 KB/s
        c, data = self.begin_download(server, "a.bin")
        os.kill(server.process.pid, signal.SIGTERM)
        status, took = self.wait_exit(server, 8)
        self.assertIn(status, CLEAN_EXIT)
        self.assertGreater(took, 0.8)
        self.assertLess(took, 3.5)
        data.close()

    def test_a_second_signal_stops_at_once(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=60, MAX_DOWNLOAD_SPEED=50)
        self.put_file(server, "a.bin", payload(600 * KB))
        c, data = self.begin_download(server, "a.bin")
        os.kill(server.process.pid, signal.SIGTERM)
        time.sleep(0.5)
        self.assertIsNone(server.process.poll())                    # waiting for the transfer
        os.kill(server.process.pid, signal.SIGTERM)
        status, took = self.wait_exit(server, 5)
        self.assertEqual(status, -signal.SIGTERM)                   # ended by the signal, as before
        self.assertLess(took, 2.0)
        data.close()

    def test_grace_zero_is_the_old_behaviour(self):
        server = self.start(SHUTDOWN_GRACE_SECONDS=0, MAX_DOWNLOAD_SPEED=50)
        self.put_file(server, "a.bin", payload(600 * KB))
        c, data = self.begin_download(server, "a.bin")
        os.kill(server.process.pid, signal.SIGTERM)
        status, took = self.wait_exit(server, 5)
        self.assertEqual(status, -signal.SIGTERM)
        self.assertLess(took, 2.0)
        data.close()

    def test_with_the_supervisor_it_stops_and_is_not_restarted(self):
        server = self.start(RESPAWN_PROCESS="true")
        content = payload(300 * KB)
        self.put_file(server, "a.bin", content)
        c, data = self.begin_download(server, "a.bin")
        os.kill(server.process.pid, signal.SIGTERM)                 # the supervisor
        code, got = self.finish_download(c, data)
        self.assertEqual((code, got == content), (226, True))      # the server it started lets the transfer end
        status, _ = self.wait_exit(server, 10)
        self.assertIn(status, CLEAN_EXIT)
        time.sleep(1.5)                                             # a supervisor that restarts the server would have done it by now
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()

    def test_the_supervisor_and_the_server_both_get_the_signal_of_a_service_manager(self):
        server = self.start(RESPAWN_PROCESS="true")
        content = payload(300 * KB)
        self.put_file(server, "a.bin", content)
        c, data = self.begin_download(server, "a.bin")
        os.killpg(server.pgid, signal.SIGTERM)                      # systemd: every process of the service
        code, got = self.finish_download(c, data)
        self.assertEqual((code, got == content), (226, True))      # the second signal did not cut the transfer
        self.assertIn(self.wait_exit(server, 10)[0], CLEAN_EXIT)

    def test_a_slow_command_in_progress_ends_too(self):
        server = self.start(HASH_MAX_SIZE_MB=1024)
        path = os.path.join(server.home, "big.bin")
        with open(path, "wb") as f:
            f.truncate(400 * 1024 * KB)                              # a sparse file of 400 MB: its checksum takes a while
        os.chmod(path, 0o666)
        c = FtpControl(PORT, server.user, server.password, timeout=60)
        self.addCleanup(c.close)
        c.send("XSHA256 big.bin")
        time.sleep(0.2)
        os.kill(server.process.pid, signal.SIGTERM)
        reply = c.read_reply()
        self.assertEqual(reply[0], 250, reply)                       # the checksum was not cut
        self.assertIn(self.wait_exit(server, 10)[0], CLEAN_EXIT)

    def test_a_stopped_server_says_so_in_the_log(self):
        server = self.start()
        os.kill(server.process.pid, signal.SIGTERM)
        self.wait_exit(server, 5)
        text = server.read_log() + server.log_folder_text()
        self.assertIn("Stopping", text)
        self.assertIn("Stopped", text)


class AfterARestartTests(unittest.TestCase):
    def test_the_server_of_after_a_restart_stops_by_itself(self):
        """It had the pid of the server of before: a SIGTERM was passed on (SIGUSR1) to a process that was not its own."""
        server = UFTPTestServer(port=PORT, extra_config={"RESPAWN_PROCESS": "true", "SHUTDOWN_GRACE_SECONDS": 20, "MAXIMUM_LOG_FILES": 2})
        self.addCleanup(server.stop)
        server.start()

        def child():
            with open("/proc/{0}/task/{0}/children".format(server.process.pid)) as f:
                numbers = f.read().split()
            return int(numbers[0]) if numbers else 0

        first = child()
        os.kill(first, signal.SIGKILL)
        deadline = time.monotonic() + 10
        while child() in (0, first) and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(1)
        c = FtpControl(PORT, server.user, server.password)
        self.addCleanup(c.close)
        data = c.pasv()                                  # something to wait for: the server does not end at once
        with open(os.path.join(server.home, "big"), "wb") as f:
            f.truncate(200 << 20)
        self.assertEqual(c.cmd("RETR big")[0], 150)
        os.kill(child(), signal.SIGTERM)
        deadline = time.monotonic() + 5
        while "stop requested by SIGTERM" not in server.log_folder_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        text = server.log_folder_text()
        self.assertIn("uFTP stop requested by SIGTERM", text)
        self.assertNotIn("supervisor: stop requested", text)
        data.close()


if __name__ == "__main__":
    unittest.main()
