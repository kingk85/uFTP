"""The scripts of contrib/site-commands and the recipes of the site with real clients: lftp and curl against a uFTP server.

  * backup and dump scripts: the parameter is hostile; credentials only from a file; a failing dump is a failing job (stand-ins for mysqldump and pg_dump,
    no real database)
  * lftp: a file keeps its date when it is put (MFMT), the checksum commands (`quote XSHA256 file`), a mirror in both directions that only moves what changed
    (it needs the dates to be right), the whole SITE RUN flow (run, ask the state, download the result)
  * curl: upload and download

The tests of the clients are skipped when lftp or curl is not installed.

Normally run through test/run_tests.sh. Standalone:  python3 test/test_site_commands.py -v
Environment overrides:  UFTP_BIN, UFTP_RECIPES_PORT (default 2210)
"""
import gzip
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402

PORT = int(os.environ.get("UFTP_RECIPES_PORT", "2210"))
EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "contrib", "site-commands")
CLEAN = {"PATH": "/usr/bin:/bin", "LANG": "C"}


class ScriptBase(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-recipes-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        os.chmod(self.work, 0o755)
        self.home = os.path.join(self.work, "home")
        os.mkdir(self.home)
        os.chmod(self.home, 0o777)

    def script(self, name):
        target = os.path.join(self.work, name)
        shutil.copy(os.path.join(EXAMPLES, name), target)
        os.chmod(target, 0o755)
        return target

    def run_script(self, name, *arguments, **env):
        environment = dict(CLEAN, UFTP_HOME=self.home + "/", UFTP_USER="alice", UFTP_JOB="1", TMPDIR=self.work)
        environment.update(env)
        return subprocess.run([self.script(name)] + list(arguments), capture_output=True, env=environment, timeout=20)


class BackupScriptTests(ScriptBase):
    def test_a_folder_becomes_an_archive_on_stdout(self):
        os.makedirs(os.path.join(self.home, "photos", "2024"))
        with open(os.path.join(self.home, "photos", "2024", "a.txt"), "w") as f:
            f.write("data")
        with open(os.path.join(self.home, "uftp-job-3.out"), "w") as f:
            f.write("an earlier job")
        result = self.run_script("uftp-backup-folder", "photos")
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as tar:
            self.assertEqual(tar.getnames(), ["photos", "photos/2024", "photos/2024/a.txt"])

    def test_hostile_parameters_are_refused(self):
        os.mkdir(os.path.join(self.home, "photos"))
        for parameter in ("/etc", "../x", "a/../../b", "-rf", "photos;id", "a b", "$(id)", "`id`", "a|b", "", "x" * 200):
            result = self.run_script("uftp-backup-folder", parameter) if parameter != "" else self.run_script("uftp-backup-folder", "--")
            self.assertNotEqual(result.returncode, 0, repr(parameter))
            self.assertEqual(result.stdout, b"", repr(parameter))

    def test_a_missing_folder_fails_and_no_parameter_is_the_whole_home(self):
        self.assertEqual(self.run_script("uftp-backup-folder", "nothing").returncode, 2)
        with open(os.path.join(self.home, "f.txt"), "w") as f:
            f.write("x")
        result = self.run_script("uftp-backup-folder")
        self.assertEqual(result.returncode, 0)
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as tar:
            self.assertIn("./f.txt", tar.getnames())


class DumpScriptTests(ScriptBase):
    """The stand-in dump program writes a fixed text and records how it was called."""

    def stand_in(self, name, fail=False):
        path = os.path.join(self.work, name)
        self.record = os.path.join(self.work, "record.txt")
        with open(path, "w") as f:
            f.write(f'#!/bin/sh\necho "$@" > {self.record}\nenv >> {self.record}\n' + ('echo "dump error" >&2; exit 5\n' if fail else 'echo "-- the dump of the database"\n'))
        os.chmod(path, 0o755)
        return path

    def test_mysql(self):
        config = os.path.join(self.work, "mysql.cnf")
        with open(config, "w") as f:
            f.write("[client]\nuser=u\npassword=secretpw\n")
        result = self.run_script("uftp-dump-mysql", "shop", MYSQLDUMP=self.stand_in("mysqldump"), UFTP_MYSQL_CONFIG=config)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gzip.decompress(result.stdout), b"-- the dump of the database\n")
        with open(self.record) as f:
            first = f.readline()
        self.assertIn("--defaults-extra-file=" + config, first)
        self.assertNotIn("secretpw", first)                                 # the credentials are in the file, not on the command line
        self.assertTrue(first.rstrip().endswith("-- shop"))

    def test_postgres(self):
        service = os.path.join(self.work, "pg_service.conf")
        with open(service, "w") as f:
            f.write("[uftp]\nhost=db\n")
        result = self.run_script("uftp-dump-postgres", "shop", PGDUMP=self.stand_in("pg_dump"), UFTP_PG_SERVICEFILE=service)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gzip.decompress(result.stdout), b"-- the dump of the database\n")
        with open(self.record) as f:
            text = f.read()
        self.assertIn("--dbname=shop", text.split("\n")[0])
        self.assertIn("PGSERVICE=uftp", text)

    def test_a_failing_dump_is_a_failing_job(self):
        config = os.path.join(self.work, "mysql.cnf")
        open(config, "w").write("[client]\n")
        result = self.run_script("uftp-dump-mysql", "shop", MYSQLDUMP=self.stand_in("mysqldump", fail=True), UFTP_MYSQL_CONFIG=config)
        self.assertEqual(result.returncode, 5)                              # not hidden by gzip
        self.assertIn(b"dump error", result.stderr)

    def test_hostile_database_names_never_reach_the_dump_program(self):
        config = os.path.join(self.work, "mysql.cnf")
        service = os.path.join(self.work, "pg_service.conf")
        open(config, "w").write("[client]\n")
        open(service, "w").write("[uftp]\n")
        for name in ("shop;id", "shop name", "a'b", "--all-databases", "-x", "a/b", "a.b", "$(id)", "x" * 70, "ba`d"):
            for script, env in (("uftp-dump-mysql", {"MYSQLDUMP": self.stand_in("mysqldump"), "UFTP_MYSQL_CONFIG": config}),
                                ("uftp-dump-postgres", {"PGDUMP": self.stand_in("pg_dump"), "UFTP_PG_SERVICEFILE": service})):
                if os.path.exists(self.record):
                    os.remove(self.record)
                result = self.run_script(script, name, **env)
                self.assertNotEqual(result.returncode, 0, (script, name))
                self.assertFalse(os.path.exists(self.record), (script, name))

    def test_no_credentials_file_is_a_failure(self):
        result = self.run_script("uftp-dump-mysql", "shop", MYSQLDUMP=self.stand_in("mysqldump"), UFTP_MYSQL_CONFIG=os.path.join(self.work, "none.cnf"))
        self.assertEqual(result.returncode, 2)
        self.assertFalse(os.path.exists(self.record))


@unittest.skipUnless(shutil.which("lftp"), "lftp is not installed")
class LftpRecipeTests(ScriptBase):
    def setUp(self):
        super().setUp()
        self.local = os.path.join(self.work, "local")
        os.mkdir(self.local)
        backup = self.script("uftp-backup-folder")
        self.server = UFTPTestServer(port=PORT, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "PERMISSIONS_0": "all,run", "SITE_COMMAND_backup": backup})
        self.addCleanup(self.server.stop)
        self.server.start()

    def lftp(self, commands):
        result = subprocess.run(["lftp", "-c", "set net:max-retries 1; set net:timeout 5; set ftp:ssl-allow no; "
                                 f"open -u {self.server.user},{self.server.password} ftp://127.0.0.1:{PORT}; {commands}; bye"],
                                capture_output=True, text=True, timeout=60, cwd=self.local)
        return result.stdout + result.stderr

    def make(self, name, content, mtime):
        path = os.path.join(self.local, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
        os.utime(path, (mtime, mtime))
        return path

    def test_a_put_keeps_the_date(self):
        self.make("a.txt", "hello\n" * 100, 1500000000)
        self.lftp("put a.txt")
        self.assertEqual(int(os.stat(os.path.join(self.server.home, "a.txt")).st_mtime), 1500000000)       # MFMT

    def test_the_checksum_of_a_file_without_downloading_it(self):
        self.make("a.txt", "hello\n" * 5000, 1500000000)
        out = self.lftp("put a.txt; quote XSHA256 a.txt; quote XMD5 a.txt; quote XCRC a.txt")
        data = open(os.path.join(self.local, "a.txt"), "rb").read()
        self.assertIn("250 " + hashlib.sha256(data).hexdigest(), out)
        self.assertIn("250 " + hashlib.md5(data).hexdigest(), out)
        self.assertIn("250 %08x" % __import__("zlib").crc32(data), out)

    def test_a_mirror_moves_only_what_changed(self):
        self.make("site/a.txt", "one", 1500000000)
        self.make("site/b.txt", "two", 1500000000)
        first = self.lftp("mirror -R --only-newer --verbose site /site")
        self.assertIn("a.txt", first)
        self.assertIn("b.txt", first)
        second = self.lftp("mirror -R --only-newer --verbose site /site")
        self.assertNotIn("a.txt", second)                                    # nothing to do: the dates on the server are the ones of the files
        self.assertNotIn("b.txt", second)
        self.make("site/b.txt", "two changed", 1600000000)
        third = self.lftp("mirror -R --only-newer --verbose site /site")
        self.assertIn("b.txt", third)
        self.assertNotIn("a.txt", third)
        with open(os.path.join(self.server.home, "site", "b.txt")) as f:
            self.assertEqual(f.read(), "two changed")

    def test_a_mirror_the_other_way(self):
        os.makedirs(os.path.join(self.server.home, "docs"))
        for name, content in (("x.txt", "xx"), ("y.txt", "yy")):
            path = os.path.join(self.server.home, "docs", name)
            open(path, "w").write(content)
            os.chmod(path, 0o666)
            os.utime(path, (1500000000, 1500000000))
        self.lftp("mirror --only-newer docs got")
        self.assertEqual(open(os.path.join(self.local, "got", "x.txt")).read(), "xx")
        self.assertEqual(int(os.stat(os.path.join(self.local, "got", "x.txt")).st_mtime), 1500000000)
        again = self.lftp("mirror --only-newer --verbose docs got")
        self.assertNotIn("x.txt", again)

    def test_the_whole_site_run_flow(self):
        self.make("photos/a.txt", "photo data", 1500000000)
        self.lftp("mirror -R photos /photos")
        started = self.lftp("quote SITE RUN backup photos")
        job = re.search(r"250 Job (\d+) started", started)
        self.assertIsNotNone(job, started)
        job = job.group(1)
        status = ""
        deadline = time.monotonic() + 15
        while "finished" not in status and time.monotonic() < deadline:
            time.sleep(0.3)
            status = self.lftp(f"quote SITE STATUS {job}")
        self.assertIn("finished, exit 0", status)
        self.lftp(f"get uftp-job-{job}.out -o result.tar.gz")
        with tarfile.open(os.path.join(self.local, "result.tar.gz")) as tar:
            self.assertEqual(tar.extractfile("photos/a.txt").read(), b"photo data")


@unittest.skipUnless(shutil.which("curl"), "curl is not installed")
class CurlRecipeTests(ScriptBase):
    def test_upload_and_download(self):
        server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1})
        self.addCleanup(server.stop)
        server.start()
        source = os.path.join(self.work, "up.bin")
        data = os.urandom(300000)
        open(source, "wb").write(data)
        base = f"ftp://{server.user}:{server.password}@127.0.0.1:{PORT + 1}/"
        up = subprocess.run(["curl", "-sS", "--fail", "-T", source, base + "up.bin"], capture_output=True, timeout=30)
        self.assertEqual(up.returncode, 0, up.stderr)
        self.assertEqual(open(os.path.join(server.home, "up.bin"), "rb").read(), data)
        down = subprocess.run(["curl", "-sS", "--fail", base + "up.bin"], capture_output=True, timeout=30)
        self.assertEqual(down.stdout, data)
        missing = subprocess.run(["curl", "-sS", "--fail", base + "nothing.bin"], capture_output=True, timeout=30)
        self.assertNotEqual(missing.returncode, 0)


if __name__ == "__main__":
    unittest.main()
