"""The tables of the addresses: failed logins and new connections.

Normally run through test/run_tests.sh. Standalone:
  python3 test/test_address_table.py -v
Environment overrides: UFTP_BIN, UFTP_ADDRESS_PORT (default 2382).
"""

import glob
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, HOST  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PORT = int(os.environ.get("UFTP_ADDRESS_PORT", "2382"))

HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include "library/addressTable.h"
#define CHECK(x) do { if (!(x)) { printf("line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
static char name[64];
static const char *ip(int n) { snprintf(name, sizeof(name), "10.%d.%d.%d", n >> 16 & 255, n >> 8 & 255, n & 255); return name; }
int main(void)
{
    time_t t = 1000000;
    /* the lock out: the limit, the time, the sliding window */
    CHECK(!addressIsBlocked("a", 3, 300, t));
    addressLoginFailed("a", 3, 300, t); addressLoginFailed("a", 3, 300, t);
    CHECK(!addressIsBlocked("a", 3, 300, t));
    addressLoginFailed("a", 3, 300, t + 299);
    CHECK(addressIsBlocked("a", 3, 300, t + 300));
    CHECK(!addressIsBlocked("b", 3, 300, t + 300));
    addressLoginFailed("a", 3, 300, t + 400);               /* blocked: does not last longer */
    CHECK(addressIsBlocked("a", 3, 300, t + 598));
    CHECK(!addressIsBlocked("a", 3, 300, t + 599));
    CHECK(!addressIsBlocked("a", 3, 300, t + 600));
    addressLoginFailed("a", 3, 300, t + 600);               /* it starts again from one */
    addressLoginFailed("a", 3, 300, t + 601);
    CHECK(!addressIsBlocked("a", 3, 300, t + 602));
    addressLoginFailed("a", 3, 300, t + 602);
    CHECK(addressIsBlocked("a", 3, 300, t + 602));
    /* old failures do not count */
    addressLoginFailed("c", 2, 300, t); addressLoginFailed("c", 2, 300, t + 300);
    CHECK(!addressIsBlocked("c", 2, 300, t + 300));
    /* no limit */
    for (int i = 0; i < 100; i++) addressLoginFailed("d", 0, 300, t);
    CHECK(!addressIsBlocked("d", 0, 300, t));
    /* one try */
    addressLoginFailed("e", 1, 300, t + 602);
    CHECK(addressIsBlocked("e", 1, 300, t + 602));

    /* a flood of new addresses: the blocked one stays, the memory does not grow, the one that tries hard is not forgotten */
    addressLoginFailed("hard", 50000, 300, t + 602);
    for (int i = 0; i < 20 * ADDRESS_TABLE_SIZE; i++)
    {
        addressLoginFailed(ip(i), 3, 300, t + 602);
        if (i % 8 == 0) addressLoginFailed("hard", 20 * ADDRESS_TABLE_SIZE / 8 + 1, 300, t + 602);
    }
    CHECK(addressIsBlocked("a", 3, 300, t + 603));
    CHECK(addressIsBlocked("hard", 3, 300, t + 603));
    /* a flood of blocked addresses: the last ones are blocked, the oldest are forgotten */
    for (int i = 0; i < 3 * ADDRESS_TABLE_SIZE; i++)
        for (int k = 0; k < 3; k++) addressLoginFailed(ip(1000000 + i), 3, 300, t + 700);
    CHECK(addressIsBlocked(ip(1000000 + 3 * ADDRESS_TABLE_SIZE - 1), 3, 300, t + 700));
    CHECK(addressIsBlocked(ip(1000000 + 2 * ADDRESS_TABLE_SIZE), 3, 300, t + 700));
    CHECK(!addressIsBlocked(ip(1000000), 3, 300, t + 700));

    /* connections: the window, no address changes the count of another */
    for (int i = 1; i <= 5; i++) CHECK(addressNewConnection("x", 60, t) == i);
    CHECK(addressNewConnection("x", 60, t + 59) == 6);
    CHECK(addressNewConnection("x", 60, t + 60) == 1);
    for (int round = 1; round <= 4; round++)
        for (int i = 0; i < ADDRESS_TABLE_SIZE / 2; i++) CHECK(addressNewConnection(ip(i), 60, t + 100) == round);
    for (int i = 0; i < 5 * ADDRESS_TABLE_SIZE; i++)
    {
        addressNewConnection(ip(2000000 + i), 60, t + 200);
        CHECK(addressNewConnection("flooder", 60, t + 200) == i + 1);
    }
    /* the clean up */
    addressTablesClean(300, t + 750);
    CHECK(addressIsBlocked(ip(1000000 + 3 * ADDRESS_TABLE_SIZE - 1), 3, 300, t + 750));
    addressTablesClean(300, t + 2000);
    CHECK(!addressIsBlocked(ip(1000000 + 3 * ADDRESS_TABLE_SIZE - 1), 3, 300, t + 2000));
    CHECK(addressNewConnection("flooder", 60, t + 2000) == 1);
    addressTablesClean(300, t + 9000);
    addressTablesClean(300, t + 9000);
    puts("fine");
    return 0;
}
"""


class TableTests(unittest.TestCase):
    def build(self, *flags):
        work = tempfile.mkdtemp(prefix="uftp-table-")
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        source, binary = os.path.join(work, "h.c"), os.path.join(work, "h")
        with open(source, "w") as f:
            f.write(HARNESS)
        files = glob.glob(os.path.join(ROOT, "library/ckeep/src/*.c")) + [os.path.join(ROOT, "library/addressTable.c")]
        try:
            result = subprocess.run(["cc", "-g", "-O1", "-Wall", *flags, "-I" + ROOT, "-I" + os.path.join(ROOT, "library"),
                                     "-I" + os.path.join(ROOT, "library/ckeep/include"), source, *files, "-o", binary], capture_output=True, text=True)
        except OSError as e:
            self.skipTest("no compiler: %s" % e)
        if result.returncode != 0 and "-fsanitize" in " ".join(flags):
            self.skipTest("no sanitizer")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return subprocess.run([binary], capture_output=True, text=True, timeout=120)

    def test_the_rules(self):
        for size in (32, 64, 4096):
            with self.subTest(size=size):
                result = self.build("-DADDRESS_TABLE_SIZE=%d" % size)
                self.assertEqual(result.stdout.strip(), "fine", result.stderr)

    def test_the_rules_with_the_sanitizers(self):
        """Also: no memory is lost when an address is forgotten or cleaned (LeakSanitizer)."""
        result = self.build("-DADDRESS_TABLE_SIZE=64", "-fsanitize=address,undefined", "-fno-sanitize-recover")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "fine"), result.stderr[:2000])


class ServerTests(unittest.TestCase):
    def start(self, **config):
        server = UFTPTestServer(port=PORT, max_connections=200, max_per_ip=0, extra_config=config)
        self.addCleanup(server.stop)
        server.start()
        return server

    def connect(self, address):
        s = socket.create_connection((HOST, PORT), timeout=5, source_address=(address, 0))
        return s, s.recv(300).decode()

    def login(self, address, password):
        s, _ = self.connect(address)
        try:
            s.sendall(b"USER username\r\n")
            s.recv(300)
            s.sendall(b"PASS %s\r\n" % password)
            return s.recv(300).decode()
        finally:
            s.close()

    def test_the_lock_out_is_of_the_address(self):
        self.start(MAX_CONNECTION_TRY_PER_IP=3)
        for _ in range(3):
            self.assertIn("Invalid username", self.login("127.0.1.1", b"wrong"))
        self.assertIn("blacklisted", self.login("127.0.1.1", b"password"))
        self.assertTrue(self.login("127.0.1.2", b"password").startswith("230"))

    def test_a_flood_does_not_free_a_blocked_address(self):
        server = self.start(MAX_CONNECTION_TRY_PER_IP=2)
        for _ in range(2):
            self.login("127.0.1.1", b"wrong")
        start = time.monotonic()
        for i in range(1200):
            self.login("127.1.%d.%d" % (i // 250, i % 250 + 1), b"wrong")
        self.assertLess(time.monotonic() - start, 20)
        self.assertIn("blacklisted", self.login("127.0.1.1", b"password"))
        self.assertTrue(server.is_running())

    def test_two_addresses_that_alternate(self):
        """With the old table (256 entries, hash * 33) these two had the same entry, and each one started the count of the other again."""
        def slot(text):
            value = 5381
            for c in text:
                value = (value * 33 + ord(c)) & 0xFFFFFFFF
            return value % 256

        self.start(MAX_CONNECTION_RATE_PER_IP=5)
        seen = {}
        pair = None
        for i in range(1, 4000):
            address = "127.2.%d.%d" % (i // 250, i % 250 + 1)
            first = seen.setdefault(slot(address), address)
            if first != address:
                pair = (first, address)
                break
        refused = 0
        for _ in range(15):
            for address in pair:
                s, line = self.connect(address)
                s.close()
                refused += line.startswith("421")
        self.assertEqual(refused, 20)                            # 10 of 15 for each


if __name__ == "__main__":
    unittest.main()
