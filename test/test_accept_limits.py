"""A connection that is refused does not send anybody away from a full server.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_accept_limits.py -v
Environment overrides: UFTP_BIN, UFTP_LIMITS_PORT (default 2378).
"""

import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402

PORT = int(os.environ.get("UFTP_LIMITS_PORT", "2378"))


class AcceptLimitTests(unittest.TestCase):
    def start(self, **options):
        config = dict({"MAXIMUM_LOG_FILES": 2, "LOGIN_TIMEOUT": 0}, **options.pop("config", {}))
        server = UFTPTestServer(port=PORT, extra_config=config, **options)
        self.addCleanup(server.stop)
        server.start()
        time.sleep(0.3)
        return server

    def connect(self, address):
        """(socket, first line) of a connection from 127.0.0.<address>."""
        s = socket.create_connection((HOST, PORT), timeout=5, source_address=("127.0.0.%d" % address, 0))
        self.addCleanup(s.close)
        return s, s.recv(300).decode()

    def alive(self, s):
        s.sendall(b"NOOP\r\n")
        try:
            return s.recv(300).startswith(b"200")
        except OSError:
            return False

    def closed(self, s):
        try:
            while s.recv(300):
                pass
            return True
        except socket.timeout:
            return False
        except OSError:
            return True

    def test_the_limit_for_the_address_comes_first(self):
        self.start(max_connections=3, max_per_ip=2)
        victim, _ = self.connect(2)
        mine = [self.connect(3)[0] for _ in range(2)]
        for _ in range(20):
            s, line = self.connect(3)
            self.assertTrue(line.startswith("530 too many connection"), line)
            self.assertIn("127.0.0.3", line)
            self.assertTrue(self.closed(s))
        for s in [victim] + mine:
            self.assertTrue(self.alive(s))

    def test_the_limit_of_the_rate_comes_first(self):
        self.start(max_connections=3, max_per_ip=0, config={"MAX_CONNECTION_RATE_PER_IP": 2})
        victim, _ = self.connect(2)
        mine = [self.connect(3)[0] for _ in range(2)]
        for _ in range(20):
            s, line = self.connect(3)
            self.assertTrue(line.startswith("421 Too many connections from your address"), line)
            self.assertTrue(self.closed(s))
        for s in [victim] + mine:
            self.assertTrue(self.alive(s))

    def test_a_good_connection_still_takes_the_place_of_the_oldest(self):
        self.start(max_connections=2, max_per_ip=5)
        oldest, _ = self.connect(2)
        time.sleep(1.1)
        other, _ = self.connect(3)
        new, line = self.connect(4)
        self.assertTrue(line.startswith("220"), line)
        self.assertTrue(self.closed(oldest))
        self.assertTrue(self.alive(other) and self.alive(new))

    def test_the_oldest_is_the_one_that_came_first_also_in_the_same_second(self):
        """The place in the table is not the age: here the newest connection is in the first place."""
        self.start(max_connections=4, max_per_ip=20)
        time.sleep(1.02 - time.time() % 1)                          # the whole test in one second
        begin = int(time.time())
        idle = [self.connect(n)[0] for n in (2, 3, 4, 5)]
        idle[0].sendall(b"QUIT\r\n")
        while idle[0].recv(300):
            pass
        time.sleep(0.2)
        newest = self.connect(6)[0]
        if int(time.time()) != begin:
            self.skipTest("this machine is too slow now")
        self.assertTrue(self.connect(7)[1].startswith("220"))
        self.assertEqual([self.alive(s) for s in (idle[1], idle[2], idle[3], newest)], [False, True, True, True])

    def test_a_server_full_of_users(self):
        server = self.start(max_connections=2, max_per_ip=5)
        users = []
        for address in (2, 3):
            s, _ = self.connect(address)
            for line in ("USER " + server.user, "PASS " + server.password):
                s.sendall(line.encode() + b"\r\n")
                s.recv(300)
            users.append(s)
        for _ in range(10):
            s, line = self.connect(4)
            self.assertRegex(line, r"^421 .*maximum number of connections")
            self.assertTrue(self.closed(s))
        self.assertTrue(all(self.alive(s) for s in users))

    def test_refused_connections_take_no_slot_and_leave_no_descriptor(self):
        server = self.start(max_connections=10, max_per_ip=1)
        self.connect(3)
        fds = "/proc/%d/fd" % server.process.pid
        before = []                                             # one can be open for a moment (a line of the log): the lowest is the one that counts
        for _ in range(10):
            before.append(len(os.listdir(fds)))
            time.sleep(0.05)
        for _ in range(200):
            self.assertTrue(self.connect(3)[1].startswith("530"))
        after = []
        for _ in range(10):
            time.sleep(0.05)
            after.append(len(os.listdir(fds)))
        self.assertEqual(min(after), min(before))
        for address in range(4, 13):                            # all the other slots are free
            self.assertTrue(self.connect(address)[1].startswith("220"))

    def test_the_place_is_free_again_when_a_client_leaves(self):
        self.start(max_connections=10, max_per_ip=1)
        s, line = self.connect(3)
        self.assertTrue(line.startswith("220"))
        s.close()
        time.sleep(0.3)
        self.assertTrue(self.connect(3)[1].startswith("220"))

    def test_the_log_says_who(self):
        server = self.start(max_connections=3, max_per_ip=1, config={"MAX_CONNECTION_RATE_PER_IP": 3})
        for _ in range(3):
            self.connect(3)
        self.connect(4)
        for _ in range(3):
            self.connect(3)
        time.sleep(0.5)
        log = server.log_folder_text()
        self.assertRegex(log, r"too many connection from ip address: (::ffff:)?127\.0\.0\.3 maximum allowed: 1")

    @unittest.skipUnless(socket.has_ipv6, "no IPv6")
    def test_ipv6(self):
        self.start(max_connections=3, max_per_ip=1)
        try:
            first = socket.create_connection(("::1", PORT), timeout=5)
        except OSError:
            self.skipTest("the server does not listen on IPv6")
        self.addCleanup(first.close)
        self.assertTrue(first.recv(300).startswith(b"220"))
        second = socket.create_connection(("::1", PORT), timeout=5)
        self.addCleanup(second.close)
        self.assertTrue(second.recv(300).startswith(b"530"))
        first.sendall(b"USER username\r\nPASS password\r\nEPSV\r\n")
        time.sleep(0.5)
        self.assertIn(b"229", first.recv(500))


if __name__ == "__main__":
    unittest.main()
