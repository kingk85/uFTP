"""Memory of the connection slots: a slot that is not used holds (almost) no memory.

Before, every slot reserved about 22 KB (the text buffers of the connection) plus, with TLS, two TLS objects of about 8 KB, all made at start:
MAXIMUM_ALLOWED_FTP_CONNECTION = 10000 took about 385 MB before the first client. Now the buffers are made when a connection is accepted and freed when
it ends, and the TLS objects when AUTH TLS or a protected data connection needs them: the same server takes about 20 MB.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_slot_memory.py -v
Environment overrides:  UFTP_BIN, UFTP_SLOT_PORT (default 2198)
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl, tls_client_context  # noqa: E402
from test_server_resilience import sanitizer_factor  # noqa: E402

PORT = int(os.environ.get("UFTP_SLOT_PORT", "2198"))


def build_has_tls(server):
    """The build answers AUTH TLS in FEAT (the test server has a certificate in any case)."""
    c = FtpControl(server.port, login=False)
    try:
        return "AUTH TLS" in c.cmd("FEAT")[1]
    finally:
        c.close()


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS"):
                return int(line.split()[1])
    raise RuntimeError("no VmRSS")


class SlotMemoryTests(unittest.TestCase):

    def start(self, slots, port=PORT):
        server = UFTPTestServer(port=port, idle_timeout=60, max_connections=slots, max_per_ip=slots, extra_config={"MAXIMUM_LOG_FILES": 1})
        self.addCleanup(server.stop)
        try:
            server.start(startup_timeout=30)
        except FileNotFoundError as e:
            raise unittest.SkipTest(str(e))
        time.sleep(0.5)
        return server

    def test_ten_thousand_slots_take_little_memory(self):
        server = self.start(10000)
        used = rss_kb(server.process.pid)
        # before: about 385000 KB (without TLS about 220000). Now the slots are about 1 KB each.
        self.assertLess(used, 60000 * (3 if sanitizer_factor() > 1 else 1), f"the idle server takes {used} KB with 10000 slots")

    def test_the_memory_is_for_the_connections_that_exist(self):
        server = self.start(2000)
        before = rss_kb(server.process.pid)
        clients = [FtpControl(PORT, server.user, server.password) for _ in range(100)]
        self.addCleanup(lambda: [c.close() for c in clients])
        for c in clients:
            self.assertEqual(c.cmd("NOOP")[0], 200)
        during = rss_kb(server.process.pid)
        self.assertGreater(during, before)                         # the connections take their buffers...
        allowed = 100 * 60 * (3 if sanitizer_factor() > 1 else 1)   # ...about 20 KB each, never more than 60 KB (a sanitizer adds its own memory)
        self.assertLess(during - before, allowed)
        for c in clients:
            c.close()
        time.sleep(1.0)
        # the server answers again and the memory does not keep growing with the sessions
        c = FtpControl(PORT, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_many_sessions_one_after_the_other_do_not_leak(self):
        server = self.start(50)

        def sessions(count):
            for _ in range(count):
                c = FtpControl(PORT, server.user, server.password)
                self.assertEqual(c.cmd("NOOP")[0], 200)
                c.cmd("QUIT")
                c.close()

        # The first batches are the warm-up (the allocator, and a sanitizer, take memory the first times). A leak of the 21 KB of a connection would
        # add 3 MB to EVERY batch of 150 sessions: the last batches must add almost nothing.
        sizes = []
        for _ in range(5):
            sessions(150)
            time.sleep(0.3)
            sizes.append(rss_kb(server.process.pid))
        self.assertLess(sizes[4] - sizes[3], 1000, f"the memory still grows with the sessions: {sizes}")
        self.assertLess(sizes[4] - sizes[2], 1500, f"the memory still grows with the sessions: {sizes}")

    def test_a_slot_used_again_works_with_and_without_tls(self):
        server = self.start(3)
        for round_ in range(12):
            c = FtpControl(PORT, server.user, server.password)
            if round_ % 2 == 0 and build_has_tls(server):
                c.start_tls()
                c.cmd(f"USER {server.user}")
                self.assertEqual(c.cmd(f"PASS {server.password}")[0], 230)
                self.assertEqual(c.cmd("PBSZ 0")[0], 200)
                self.assertEqual(c.cmd("PROT P")[0], 200)
            data = c.pasv() if round_ % 2 else None
            if data is not None:
                data.close()
            self.assertEqual(c.cmd("PWD")[0], 257)
            c.cmd("QUIT")
            c.close()

    # ---- the TLS object of the data connection is made when it is needed: nothing may use it before ----------------------
    def tls_session(self, server):
        c = FtpControl(PORT, login=False, timeout=5)
        self.addCleanup(c.close)
        c.start_tls()
        c.cmd(f"USER {server.user}")
        self.assertEqual(c.cmd(f"PASS {server.password}")[0], 230)
        self.assertEqual(c.cmd("PBSZ 0")[0], 200)
        self.assertEqual(c.cmd("PROT P")[0], 200)
        return c

    def assertAlive(self, server):
        self.assertIsNone(server.process.poll(), "the server died")
        c = FtpControl(PORT, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("NOOP")[0], 200)

    def test_abort_of_an_upload_after_failed_tls_data_connections(self):
        """A fuzzer found it (crash in SSL_read): the data connection of a slot had no TLS object, because it is now made by the handshake,
        and an upload that went on without a handshake read with a null pointer. The same sequence as the fuzzer: a clear text data connection where TLS
        was asked, PROT P after PASV, then an upload with ABOR."""
        server = self.start(10)
        if not build_has_tls(server):
            self.skipTest("no TLS in this build")
        c = self.tls_session(server)                      # a protected data connection, but the client sends clear text
        data = c.pasv()
        c.send("STOR a.bin")
        time.sleep(0.3)
        data.sendall(b"x" * 100)
        time.sleep(0.5)
        data.close()
        c.close()
        c = FtpControl(PORT, login=False, timeout=5)      # PROT P after PASV
        self.addCleanup(c.close)
        c.start_tls()
        c.cmd(f"USER {server.user}")
        c.cmd(f"PASS {server.password}")
        c.cmd("PBSZ 0")
        data = c.pasv()
        c.cmd("PROT P")
        c.send("STOR a.bin")
        time.sleep(0.3)
        data.sendall(b"q" * 100)
        time.sleep(0.5)
        data.close()
        c.close()
        c = self.tls_session(server)                      # an upload over EPSV, aborted
        data = c.epsv()
        c.send("STOR a.bin")
        c.read_reply()
        try:
            data = c.data_tls(raw=data)
            data.sendall(b"w" * 50000)
        except OSError:
            pass
        c.send("ABOR")
        time.sleep(0.5)
        data.close()
        c.close()
        self.assertAlive(server)

    def test_a_clear_text_data_connection_where_tls_was_asked(self):
        server = self.start(10)
        if not build_has_tls(server):
            self.skipTest("no TLS in this build")
        c = self.tls_session(server)
        data = c.pasv()
        c.send("STOR a.bin")
        time.sleep(0.3)
        data.sendall(b"x" * 100)                  # no handshake: the server must refuse, not crash
        time.sleep(0.5)
        data.close()
        c.close()
        self.assertAlive(server)

    def test_two_transfers_in_a_row_with_tls_data(self):
        server = self.start(10)
        if not build_has_tls(server):
            self.skipTest("no TLS in this build")
        c = self.tls_session(server)
        for name in ("one.bin", "two.bin"):       # the TLS object of the data connection is made again for each
            data = c.pasv()
            c.send(f"STOR {name}")
            self.assertEqual(c.read_reply()[0], 150)
            data = c.data_tls(raw=data)
            data.sendall(b"y" * 1000)
            data.close()
            self.assertEqual(c.read_reply()[0], 226)
        self.assertAlive(server)


if __name__ == "__main__":
    unittest.main()
