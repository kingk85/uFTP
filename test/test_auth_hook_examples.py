"""The examples of contrib/auth-hooks: used as hooks of a real server (file and SQLite), and run by hand with stand-ins for the clients of MySQL,
PostgreSQL and LDAP and with a local web server for the API. A stand-in is a small program that records how it was called and answers like the real one.

What is NOT tested here: a real MySQL, PostgreSQL, LDAP or web API. Those examples are declared "to adapt and try" in their README.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_auth_hook_examples.py -v
Environment overrides:  UFTP_BIN, UFTP_HOOKS_PORT (default 2206)
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer, DEFAULT_BIN  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402

PORT = int(os.environ.get("UFTP_HOOKS_PORT", "2206"))
BIN = os.path.abspath(os.environ.get("UFTP_BIN", DEFAULT_BIN))
HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "contrib", "auth-hooks")
BAD_NAMES = ["x' OR '1'='1", "a b", "../../etc/passwd", "a" * 65, "", "semi;colon", "quo\"te", "back\\slash", "per%s", "new\x01line"]


class ExampleBase(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-examples-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        os.chmod(self.work, 0o755)
        self.home = os.path.join(self.work, "home")
        os.mkdir(self.home)
        os.chmod(self.home, 0o777)

    def install(self, folder, script):
        target = os.path.join(self.work, "hook-" + script)
        shutil.copy(os.path.join(EXAMPLES, folder, script), target)
        os.chmod(target, 0o755)
        return target

    def write_conf(self, target, **values):
        with open(target + ".conf", "w") as f:
            for key, value in values.items():
                f.write(f"{key} = {value}\n")
        os.chmod(target + ".conf", 0o600)

    def run_hook(self, target, name, password, timeout=10):
        return subprocess.run([target, "auth"], input=f"{name}\n{password}\n", capture_output=True, text=True, timeout=timeout,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C"})

    def attributes(self, result):
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def stub(self, name, body):
        path = os.path.join(self.work, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, 0o755)
        return path

    def hash_of(self, password):
        out = subprocess.run([BIN, "--hash-password", "--iterations", "1000"], input=password + "\n", capture_output=True, text=True)
        if not out.stdout.startswith("$pbkdf2-sha256$"):
            self.skipTest("this build of uFTP can not make password hashes (no OpenSSL)")
        return out.stdout.strip()

    def server_with(self, hook, port=PORT):
        server = UFTPTestServer(port=port, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "AUTH_HOOK": hook})
        self.addCleanup(server.stop)
        server.start()
        return server

    def login(self, port, user, password):
        c = FtpControl(port, login=False, timeout=10)
        self.addCleanup(c.close)
        c.cmd(f"USER {user}")
        return c, c.cmd(f"PASS {password}")[0]


class FileExampleTests(ExampleBase):
    def setUp(self):
        super().setUp()
        self.hook = self.install("file", "uftp-auth-file")
        self.users = os.path.join(self.work, "users.txt")
        self.write_conf(self.hook, users_file=self.users)

    def add(self, name, password, *attributes):
        return subprocess.run([self.hook, "add", name, self.home] + list(attributes), input=password + "\n", capture_output=True, text=True)

    def test_add_then_log_in_through_a_real_server(self):
        self.assertEqual(self.add("alice", "alicepw").returncode, 0)
        self.assertEqual(self.add("viewer", "viewpw", "readonly=1").returncode, 0)
        server = self.server_with(self.hook)
        c, code = self.login(PORT, "alice", "alicepw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR a.txt", c.pasv(), b"data"), 226)
        c2, code2 = self.login(PORT, "viewer", "viewpw")
        self.assertEqual(code2, 230)
        self.assertEqual(c2.upload("STOR b.txt", c2.pasv(), b"data"), 550)           # readonly=1
        self.assertEqual(self.login(PORT, "alice", "wrong")[1], 530)
        self.assertEqual(self.login(PORT, "nobody", "x")[1], 530)
        self.assertEqual(os.stat(self.users).st_mode & 0o777, 0o600)

    def test_every_attribute_of_a_user(self):
        self.assertEqual(self.add("net", "pw", "allow_from=10.0.0.0/8,192.0.2.1", "umask=027", "permissions=all,run").returncode, 0)
        self.assertEqual(self.add("here", "pw", "allow_from=127.0.0.0/8", "deny_from=192.0.2.0/24", "umask=077").returncode, 0)
        self.server_with(self.hook)
        self.assertEqual(self.login(PORT, "net", "pw")[1], 530)
        c, code = self.login(PORT, "here", "pw")
        self.assertEqual(code, 230)
        self.assertEqual(c.upload("STOR m", c.pasv(), b"x"), 226)
        self.assertEqual(os.stat(os.path.join(self.home, "m")).st_mode & 0o777, 0o600)

    def test_a_user_added_or_removed_while_the_server_runs(self):
        self.server_with(self.hook)
        self.assertEqual(self.login(PORT, "late", "pw")[1], 530)
        self.add("late", "pw")
        self.assertEqual(self.login(PORT, "late", "pw")[1], 230)
        subprocess.run([self.hook, "remove", "late"], check=True)
        self.assertEqual(self.login(PORT, "late", "pw")[1], 530)

    def test_a_hash_made_by_uftp_is_accepted(self):
        with open(self.users, "w") as f:
            f.write("bob\t%s\t%s\t\n" % (self.hash_of("bobpw"), self.home))
        self.assertEqual(self.run_hook(self.hook, "bob", "bobpw").returncode, 0)
        self.assertEqual(self.run_hook(self.hook, "bob", "wrong").returncode, 1)

    def test_the_answer_has_home_and_attributes(self):
        self.add("dan", "pw", "permissions=list,upload", "max_connections=2")
        result = self.run_hook(self.hook, "dan", "pw")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.attributes(result), {"home": self.home, "permissions": "list,upload", "max_connections": "2"})

    def test_hostile_names_are_refused_before_anything_else(self):
        self.add("alice", "pw")
        for name in BAD_NAMES:
            self.assertEqual(self.run_hook(self.hook, name, "pw").returncode, 1, repr(name))

    def test_a_bad_attribute_is_not_stored(self):
        self.assertNotEqual(self.add("eve", "pw", "uid=0").returncode, 0)
        self.assertNotEqual(self.add("eve", "pw", "permissions=a,b").returncode, 0)


class SqliteExampleTests(ExampleBase):
    def setUp(self):
        super().setUp()
        self.hook = self.install("sqlite", "uftp-auth-sqlite")
        self.database = os.path.join(self.work, "users.db")
        self.write_conf(self.hook, database=self.database)
        subprocess.run([self.hook, "init"], check=True)

    def add(self, name, password, *attributes):
        return subprocess.run([self.hook, "add", name, self.home] + list(attributes), input=password + "\n", capture_output=True, text=True)

    def test_through_a_real_server_with_enable_and_disable(self):
        self.add("alice", "alicepw", "max_download_speed=500")
        self.server_with(self.hook)
        self.assertEqual(self.login(PORT, "alice", "alicepw")[1], 230)
        self.assertEqual(self.login(PORT, "alice", "nope")[1], 530)
        subprocess.run([self.hook, "disable", "alice"], check=True)
        self.assertEqual(self.login(PORT, "alice", "alicepw")[1], 530)           # at once, no restart
        subprocess.run([self.hook, "enable", "alice"], check=True)
        self.assertEqual(self.login(PORT, "alice", "alicepw")[1], 230)

    def test_the_attributes_of_the_row(self):
        self.add("viewer", "pw", "readonly=1", "max_connections=3", "owner_user=root")
        result = self.run_hook(self.hook, "viewer", "pw")
        self.assertEqual(self.attributes(result), {"home": self.home, "readonly": "1", "max_connections": "3", "owner_user": "root"})

    def test_a_hash_made_by_uftp_in_the_table(self):
        import sqlite3
        connection = sqlite3.connect(self.database)
        connection.execute("INSERT INTO users (name, password_hash, home) VALUES (?, ?, ?)", ("bob", self.hash_of("bobpw"), self.home))
        connection.commit()
        self.assertEqual(self.run_hook(self.hook, "bob", "bobpw").returncode, 0)
        self.assertEqual(self.run_hook(self.hook, "bob", "bad").returncode, 1)

    def test_sql_injection_does_not_work(self):
        self.add("alice", "pw")
        for name in BAD_NAMES + ["alice' --", "' OR 1=1 --", "alice'; DROP TABLE users; --"]:
            self.assertEqual(self.run_hook(self.hook, name, "pw").returncode, 1, repr(name))
        self.assertEqual(self.run_hook(self.hook, "alice", "pw").returncode, 0)        # the table is still there

    def test_a_missing_database_is_not_available_not_accepted(self):
        os.remove(self.database)
        self.assertNotIn(self.run_hook(self.hook, "alice", "pw").returncode, (0, 1))


class MysqlPostgresStubTests(ExampleBase):
    """The same checks with a stand-in client: it records its arguments and answers a row (tab separated) for one user."""

    def make(self, folder, script, **extra):
        hook = self.install(folder, script)
        self.record = os.path.join(self.work, "record.txt")
        row = "%s\t%s\t0\t\t\t100\t\t\t\t10.0.0.0/8\t\t027" % (self.hash_of("pw"), self.home)
        with open(os.path.join(self.work, "row.txt"), "w") as f:
            f.write(row + "\n")
        stub = self.stub("client", f'echo "$@" >> {self.record}\ncat >> {self.record}\nif [ "$FAIL" = 1 ]; then echo "ERROR 2002 cannot connect" >&2; exit 1; fi\ncat {self.work}/row.txt\n')
        self.write_conf(hook, command=stub, **extra)
        return hook

    def check(self, hook, queried):
        result = self.run_hook(hook, "alice", "pw")
        self.assertEqual(result.returncode, 0, result.stderr)
        attributes = self.attributes(result)
        self.assertEqual(attributes["home"], self.home)
        self.assertEqual(attributes["max_download_speed"], "100")
        self.assertEqual(attributes["allow_from"], "10.0.0.0/8")
        self.assertEqual(attributes["umask"], "027")
        for key in ("readonly", "deny_from", "owner_user"):
            self.assertNotIn(key, attributes)
        self.assertEqual(self.run_hook(hook, "alice", "wrong").returncode, 1)
        for name in BAD_NAMES + ["alice' OR '1'='1"]:
            before = os.path.getsize(self.record)
            self.assertEqual(self.run_hook(hook, name, "pw").returncode, 1, repr(name))
            self.assertEqual(os.path.getsize(self.record), before, f"the client was called with {name!r}")      # refused before the database is asked
        with open(self.record) as f:
            self.assertIn(queried, f.read())

    def test_mysql(self):
        hook = self.make("mysql", "uftp-auth-mysql", defaults_file=os.path.join(self.work, "my.cnf"))
        self.check(hook, "WHERE name = 'alice' AND enabled = 1")
        with open(self.record) as f:
            text = f.read()
        self.assertNotIn("pw", [part for part in text.split() if part == "pw"])        # the password is not on the command line
        self.assertIn("--defaults-extra-file=", text)

    def test_postgres(self):
        hook = self.make("postgres", "uftp-auth-postgres", service="uftp")
        self.check(hook, "name = :'name'")
        with open(self.record) as f:
            self.assertIn("name=alice", f.read())                                       # a psql variable, not text pasted into the query

    def test_a_database_that_fails_is_not_available(self):
        for folder, script in (("mysql", "uftp-auth-mysql"), ("postgres", "uftp-auth-postgres")):
            hook = self.make(folder, script)
            result = subprocess.run([hook, "auth"], input="alice\npw\n", capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "FAIL": "1"})
            self.assertEqual(result.returncode, 3, folder)
            self.assertNotIn("pw\n", result.stdout)

    def test_a_client_that_does_not_start_is_not_available(self):
        hook = self.install("mysql", "uftp-auth-mysql")
        self.write_conf(hook, command=os.path.join(self.work, "no-such-program"))
        self.assertEqual(self.run_hook(hook, "alice", "pw").returncode, 3)


class LdapStubTests(ExampleBase):
    def setUp(self):
        super().setUp()
        self.hook = self.install("ldap", "uftp-auth-ldap")
        self.record = os.path.join(self.work, "ldap.txt")
        stub = self.stub("ldapwhoami", f'echo "$@" >> {self.record}\nread pw\necho "password-read:$pw" >> {self.record}\n'
                                       'case "$FAILMODE" in 1) exit 255;; esac\n[ "$pw" = good ] && { echo "dn:uid=x"; exit 0; }\nexit 49\n')
        self.write_conf(self.hook, command=stub, uri="ldaps://ldap.test", dn="uid=%s,ou=people,dc=test", home=self.home + "/%s", readonly="1")

    def test_a_good_bind_is_accepted_and_the_password_is_on_stdin_only(self):
        os.mkdir(os.path.join(self.home, "alice"))
        result = self.run_hook(self.hook, "alice", "good")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attributes(result), {"home": self.home + "/alice", "readonly": "1"})
        with open(self.record) as f:
            text = f.read()
        self.assertIn("uid=alice,ou=people,dc=test", text)
        self.assertIn("password-read:good", text)
        self.assertNotIn("good", text.split("password-read:")[0])                    # not in the arguments

    def test_the_settings_for_every_user(self):
        os.mkdir(os.path.join(self.home, "alice"))
        self.write_conf(self.hook, command=os.path.join(self.work, "ldapwhoami"), uri="ldaps://ldap.test", dn="uid=%s", home=self.home + "/%s",
                        permissions="list,download", allow_from="10.0.0.0/8", umask="027", max_connections="2")
        self.assertEqual(self.attributes(self.run_hook(self.hook, "alice", "good")),
                         {"home": self.home + "/alice", "permissions": "list,download", "allow_from": "10.0.0.0/8", "umask": "027", "max_connections": "2"})

    def test_wrong_password_is_refused(self):
        self.assertEqual(self.run_hook(self.hook, "alice", "bad").returncode, 1)

    def test_an_empty_password_is_refused_without_asking_the_server(self):
        self.assertEqual(self.run_hook(self.hook, "alice", "").returncode, 1)         # an empty bind would be anonymous, and succeed
        self.assertFalse(os.path.exists(self.record))

    def test_hostile_names_never_reach_ldap(self):
        for name in BAD_NAMES + ["alice)(uid=*", "*", "alice,ou=admins"]:
            self.assertEqual(self.run_hook(self.hook, name, "good").returncode, 1, repr(name))
        self.assertFalse(os.path.exists(self.record))

    def test_a_directory_that_does_not_answer_is_not_available(self):
        result = subprocess.run([self.hook, "auth"], input="alice\ngood\n", capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "FAILMODE": "1"})
        self.assertEqual(result.returncode, 3)


class ApiExampleTests(ExampleBase):
    def setUp(self):
        super().setUp()
        self.hook = self.install("api", "uftp-auth-api")
        outer = self
        outer.seen = []
        outer.more = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.seen.append((self.headers.get("Authorization"), body))
                if body["name"] == "boom":
                    self.send_response(500)
                    self.end_headers()
                elif body["name"] == "slow":
                    time.sleep(3)
                    self.send_response(200)
                    self.end_headers()
                elif self.headers.get("Authorization") != "Bearer sekret":
                    self.send_response(401)
                    self.end_headers()
                elif body["name"] == "notjson":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"<html>")
                else:
                    answer = {"ok": body["password"] == "good", "home": outer.home, "readonly": True, "max_upload_speed": 64}
                    answer.update(outer.more)
                    data = json.dumps(answer).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.shutdown)
        self.write_conf(self.hook, url=f"http://127.0.0.1:{self.httpd.server_address[1]}/login", token="sekret", timeout="1")

    def test_accepted_with_attributes_and_the_token(self):
        result = self.run_hook(self.hook, "alice", "good")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attributes(result), {"home": self.home, "readonly": "1", "max_upload_speed": "64"})
        self.assertEqual(self.seen[0], ("Bearer sekret", {"name": "alice", "password": "good"}))

    def test_networks_umask_and_a_readonly_that_is_not_a_boolean(self):
        self.more = {"allow_from": ["10.0.0.0/8", "192.0.2.1"], "deny_from": "10.9.0.0/16", "umask": "027", "readonly": "true"}
        attributes = self.attributes(self.run_hook(self.hook, "alice", "good"))
        self.assertEqual(attributes["allow_from"], "10.0.0.0/8,192.0.2.1")
        self.assertEqual((attributes["deny_from"], attributes["umask"], attributes["readonly"]), ("10.9.0.0/16", "027", "true"))   # not a full access

    def test_refused_by_the_api(self):
        self.assertEqual(self.run_hook(self.hook, "alice", "bad").returncode, 1)

    def test_a_wrong_token_is_a_401_and_a_refusal(self):
        self.write_conf(self.hook, url=f"http://127.0.0.1:{self.httpd.server_address[1]}/login", token="other", timeout="1")
        self.assertEqual(self.run_hook(self.hook, "alice", "good").returncode, 1)

    def test_errors_and_silence_are_not_available(self):
        self.assertEqual(self.run_hook(self.hook, "boom", "x").returncode, 3)            # 500
        self.assertEqual(self.run_hook(self.hook, "notjson", "x").returncode, 3)         # not JSON
        start = time.monotonic()
        self.assertEqual(self.run_hook(self.hook, "slow", "x").returncode, 3)            # no answer in the time
        self.assertLess(time.monotonic() - start, 2.5)
        self.write_conf(self.hook, url="http://127.0.0.1:9/login", timeout="1")          # nobody listens
        self.assertEqual(self.run_hook(self.hook, "alice", "good").returncode, 3)

    def test_hostile_names_never_reach_the_api(self):
        for name in BAD_NAMES:
            self.assertEqual(self.run_hook(self.hook, name, "good").returncode, 1, repr(name))
        self.assertEqual(self.seen, [])


class OverviewTests(unittest.TestCase):
    def test_every_example_has_a_readme_and_a_conf_example_and_compiles(self):
        for folder in ("file", "sqlite", "mysql", "postgres", "ldap", "api"):
            names = os.listdir(os.path.join(EXAMPLES, folder))
            self.assertIn("README.md", names, folder)
            scripts = [n for n in names if n.startswith("uftp-auth-") and not n.endswith(".example")]
            self.assertEqual(len(scripts), 1, folder)
            self.assertTrue(any(n.endswith(".conf.example") for n in names), folder)
            path = os.path.join(EXAMPLES, folder, scripts[0])
            self.assertTrue(os.access(path, os.X_OK), path)
            subprocess.run([sys.executable, "-m", "py_compile", path], check=True)
        shutil.rmtree(os.path.join(EXAMPLES, "__pycache__"), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
