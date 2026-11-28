"""SITE RUN and SITE STATUS: the administrator lists programs (SITE_COMMAND_<name> = /path/script), a user with the permission `run` starts one in the
background with at most one parameter, and asks how it went. The contract: https://www.uftpserver.com/docs/site-run/

  SITE_COMMAND_TIMEOUT_SECONDS = 600   SITE_COMMAND_MAX_OUTPUT_MB = 1024   SITE_COMMAND_MAX_PARALLEL = 2     (off without a SITE_COMMAND_<name>)

Normally run through test/run_tests.sh. Standalone:  python3 test/test_site_run.py -v
Environment overrides:  UFTP_BIN, UFTP_SITE_PORT (default 2208)
"""
import io
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uftp_test_server import UFTPTestServer  # noqa: E402
from ftp_test_client import FtpControl  # noqa: E402
from test_server_resilience import built_with_tsan  # noqa: E402

# ThreadSanitizer makes the process exit with 66 after it has reported the (benign, known) races it saw
CLEAN_EXIT = (0, 66) if built_with_tsan() else (0,)

PORT = int(os.environ.get("UFTP_SITE_PORT", "2208"))
USERS = ["runner", "plain", "other", "viewer"]

SCRIPTS = {
    "backup": '#!/bin/sh\ntar czf - "$1"\necho "backup of $1" >&2\n',
    "report": '#!/bin/sh\nsleep 0.3\necho "args: $#:$1"\npwd\nenv | sort\nls /proc/self/fd | sort -n | tr "\\n" " "\necho\necho "$(ps -o pgid= -p $$ | tr -d " ") pid $$"\ncat /dev/stdin | wc -c\n',
    "sleepy": '#!/bin/sh\nsleep 60\n',
    "slow": '#!/bin/sh\nsleep 3\necho done\n',
    "fail": '#!/bin/sh\necho "something went wrong" >&2\nexit 3\n',
    "big": '#!/bin/sh\nyes | head -c 5000000\n',
    "child": '#!/bin/sh\nsleep 300 &\necho $! > "$UFTP_HOME/child.pid"\n',
}


class SiteBase(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="uftp-site-")
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        os.chmod(self.work, 0o755)
        self.scripts = {}
        for name, body in SCRIPTS.items():
            path = os.path.join(self.work, name + ".sh")
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)
            self.scripts[name] = path

    def server(self, commands=("backup", "report", "sleepy", "slow", "fail", "big", "child"), **config):
        settings = {"MAXIMUM_LOG_FILES": 1, "PERMISSIONS_0": "all,run", "PERMISSIONS_2": "all,run", "PERMISSIONS_3": "list,download,run"}
        for name in commands:
            settings["SITE_COMMAND_" + name] = self.scripts[name]
        settings.update(config)
        server = UFTPTestServer(port=PORT, idle_timeout=60, users=[(u, "pw") for u in USERS], extra_config=settings)
        self.addCleanup(server.stop)
        server.start()
        self.home = server.home
        return server

    def login(self, user="runner", port=PORT):
        c = FtpControl(port, user, "pw", timeout=20)
        self.addCleanup(c.close)
        return c

    def run_job(self, c, line):
        reply = c.cmd(line)
        self.assertEqual(reply[0], 250, reply)
        return int(re.search(r"Job (\d+)", reply[1]).group(1))

    def wait_job(self, c, job, states=("finished", "timeout", "ended by signal", "not started"), seconds=15):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            reply = c.cmd(f"SITE STATUS {job}")
            self.assertEqual(reply[0], 250, reply)
            if any(s in reply[1] for s in states):
                return reply[1].strip()
            time.sleep(0.1)
        self.fail("the job did not end: " + reply[1])

    def download(self, c, name):
        code, data = c.download(f"RETR {name}", c.pasv())
        self.assertEqual(code, 226, name)
        return data


class SiteRunTests(SiteBase):

    def test_a_backup_runs_in_the_background_and_its_output_is_downloaded(self):
        server = self.server()
        os.mkdir(os.path.join(self.home, "photos"))
        with open(os.path.join(self.home, "photos", "a.txt"), "w") as f:
            f.write("photo data")
        c = self.login()
        job = self.run_job(c, "SITE RUN backup photos")
        status = self.wait_job(c, job)
        self.assertIn("finished, exit 0", status)
        self.assertIn(f"uftp-job-{job}.out", status)
        archive = self.download(c, f"uftp-job-{job}.out")
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            self.assertEqual(tar.extractfile("photos/a.txt").read(), b"photo data")
        self.assertEqual(self.download(c, f"uftp-job-{job}.err"), b"backup of photos\n")

    def test_the_reply_is_at_once_and_the_job_takes_its_time(self):
        self.server()
        c = self.login()
        start = time.monotonic()
        job = self.run_job(c, "SITE RUN slow")
        self.assertLess(time.monotonic() - start, 1.0)                   # the reply does not wait for the 3 seconds
        self.assertIn("running", c.cmd(f"SITE STATUS {job}")[1])
        self.assertIn("finished, exit 0", self.wait_job(c, job))
        self.assertEqual(self.download(c, f"uftp-job-{job}.out"), b"done\n")

    def test_without_the_permission_nothing_runs(self):
        self.server()
        for user in ("plain", "viewer"):
            c = self.login(user)
            if user == "plain":                                           # `all` does not include `run`
                for line in ("SITE RUN slow", "SITE STATUS"):
                    reply = c.cmd(line)
                    self.assertEqual(reply[0], 550, reply)
                    self.assertIn("Permission denied", reply[1])
        c = self.login("viewer")                                          # list,download,run: can run
        self.assertEqual(c.cmd("SITE RUN fail")[0], 250)

    def test_it_is_off_without_commands_and_not_announced(self):
        self.server(commands=())
        c = self.login()
        self.assertEqual(c.cmd("SITE RUN backup")[0], 502)
        self.assertEqual(c.cmd("SITE STATUS")[0], 502)
        self.assertNotIn("SITE RUN", c.cmd("FEAT")[1])
        self.assertNotIn("RUN", c.cmd("SITE HELP")[1])

    def test_feat_and_help_say_it_when_on(self):
        self.server()
        c = self.login()
        text = c.cmd("FEAT")[1]
        self.assertRegex(text, r"(?m)^ SITE RUN\s*$")
        self.assertRegex(text, r"(?m)^ SITE STATUS\s*$")
        self.assertIn("RUN STATUS", c.cmd("SITE HELP")[1])

    def test_unknown_commands_and_bad_parameters_are_refused(self):
        self.server()
        c = self.login()
        self.assertEqual(c.cmd("SITE RUN nothing")[0], 550)
        reply = c.cmd("SITE RUN")
        self.assertEqual(reply[0], 501)
        self.assertIn("backup", reply[1])                                 # the names of the commands
        for parameter in ("-rf", "/etc/passwd", "../secret", "a/../b", "a;rm", "a$(id)", "a`id`", "a|b", "a&b", "x" * 129, "a\\b", "a'b", 'a"b', "a*", "a?"):
            reply = c.cmd("SITE RUN report " + parameter)
            self.assertEqual(reply[0], 550, f"{parameter!r} -> {reply}")
        self.assertEqual(c.cmd("SITE RUN report one two")[0], 501)         # two parameters
        time.sleep(0.5)
        self.assertEqual([n for n in os.listdir(self.home) if n.startswith("uftp-job-")], [])          # nothing was started

    def test_what_the_script_gets(self):
        self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN report some/folder-1.2")
        self.wait_job(c, job)
        text = self.download(c, f"uftp-job-{job}.out").decode()
        self.assertIn("args: 1:some/folder-1.2", text)
        self.assertIn(self.home.rstrip("/"), text.split("\n")[1])         # the folder of the user is the current directory
        env = dict(line.split("=", 1) for line in text.split("\n") if re.match(r"^[A-Z_]+=", line))
        self.assertEqual(env["UFTP_JOB"], str(job))
        self.assertEqual(env["UFTP_USER"], "runner")
        self.assertEqual(env["UFTP_HOME"].rstrip("/"), self.home.rstrip("/"))
        self.assertIn("127.0.0.1", env["UFTP_CLIENT_IP"])
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(sorted(set(env) - {"PWD", "SHLVL", "_", "OLDPWD"}), ["LANG", "PATH", "UFTP_CLIENT_IP", "UFTP_HOME", "UFTP_JOB", "UFTP_USER"])
        fds = [int(x) for x in re.search(r"^([0-9 ]+)$", text, re.M).group(1).split()]
        self.assertLessEqual(len([f for f in fds if f > 2]), 1, f"inherited descriptors: {fds}")        # the listing of /proc/self/fd is one
        pgid, pid = re.search(r"^(\d+) pid (\d+)$", text, re.M).groups()
        self.assertEqual(pgid, pid)                                       # a process group of its own
        self.assertEqual(text.strip().split("\n")[-1].strip(), "0")       # stdin is empty

    def test_one_job_per_user_and_isolation_between_users(self):
        self.server()
        a, b = self.login("runner"), self.login("other")
        job = self.run_job(a, "SITE RUN slow")
        reply = a.cmd("SITE RUN slow")
        self.assertEqual(reply[0], 550)
        self.assertIn("already have a job", reply[1])
        other_job = self.run_job(b, "SITE RUN fail")                      # another user: free
        self.assertEqual(b.cmd(f"SITE STATUS {job}")[0], 550)             # not his: it does not exist for him
        self.assertEqual(b.cmd("SITE STATUS 99999")[0], 550)
        self.assertIn(f"Job {other_job}", b.cmd("SITE STATUS")[1])
        listing = a.cmd("SITE STATUS")[1]
        self.assertIn(f"Job {job}", listing)
        self.assertNotIn(f"Job {other_job}", listing)
        self.wait_job(a, job)

    def test_too_many_jobs_at_the_same_time(self):
        self.server(SITE_COMMAND_MAX_PARALLEL=1)
        a, b = self.login("runner"), self.login("other")
        job = self.run_job(a, "SITE RUN slow")
        reply = b.cmd("SITE RUN slow")
        self.assertEqual(reply[0], 450, reply)
        self.wait_job(a, job)
        self.run_job(b, "SITE RUN fail")                                  # a place is free again

    def test_a_failing_script_and_its_errors(self):
        self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN fail")
        self.assertIn("finished, exit 3", self.wait_job(c, job))
        self.assertEqual(self.download(c, f"uftp-job-{job}.err"), b"something went wrong\n")

    def test_a_command_can_put_its_output_files_in_its_configured_directory(self):
        output_dir = os.path.join(self.work, "ftpjobs")
        os.mkdir(output_dir)
        self.server(SITE_COMMAND_OUTPUT_DIR_fail=output_dir)
        c = self.login()
        job = self.run_job(c, "SITE RUN fail")
        status = self.wait_job(c, job)
        self.assertIn("finished, exit 3", status)
        with open(os.path.join(output_dir, f"uftp-job-{job}.out"), "rb") as output:
            self.assertEqual(output.read(), b"")
        with open(os.path.join(output_dir, f"uftp-job-{job}.err"), "rb") as errors:
            self.assertEqual(errors.read(), b"something went wrong\n")
        self.assertFalse(os.path.exists(os.path.join(self.home, f"uftp-job-{job}.out")))
        self.assertFalse(os.path.exists(os.path.join(self.home, f"uftp-job-{job}.err")))

    def test_output_directory_is_optional_and_other_commands_keep_using_the_home(self):
        output_dir = os.path.join(self.work, "ftpjobs")
        os.mkdir(output_dir)
        self.server(SITE_COMMAND_OUTPUT_DIR_fail=output_dir)
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        self.assertIn("finished, exit 0", self.wait_job(c, job))
        self.assertEqual(self.download(c, f"uftp-job-{job}.out"), b"done\n")
        self.assertTrue(os.path.exists(os.path.join(self.home, f"uftp-job-{job}.out")))
        self.assertFalse(os.path.exists(os.path.join(output_dir, f"uftp-job-{job}.out")))

    def test_the_time_limit_kills_the_job(self):
        self.server(SITE_COMMAND_TIMEOUT_SECONDS=1)
        c = self.login()
        start = time.monotonic()
        job = self.run_job(c, "SITE RUN sleepy")
        status = self.wait_job(c, job)
        self.assertIn("timeout", status)
        self.assertLess(time.monotonic() - start, 4.0)
        time.sleep(0.3)
        self.assertEqual(subprocess.run(["pgrep", "-f", self.scripts["sleepy"]], capture_output=True, text=True).stdout.split(), [])
        self.run_job(c, "SITE RUN fail")                                  # the user can run another one

    def test_the_output_limit(self):
        self.server(SITE_COMMAND_MAX_OUTPUT_MB=1)
        c = self.login()
        job = self.run_job(c, "SITE RUN big")
        status = self.wait_job(c, job)
        size = os.path.getsize(os.path.join(self.home, f"uftp-job-{job}.out"))
        self.assertLessEqual(size, 1024 * 1024, status)
        self.assertNotIn("exit 0", status)                                # it did not get its 5 MB

    def test_what_the_script_leaves_running_is_killed(self):
        self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN child")
        self.wait_job(c, job)
        time.sleep(0.3)
        with open(os.path.join(self.home, "child.pid")) as f:
            pid = int(f.read())
        alive = os.path.exists(f"/proc/{pid}") and "Z" not in open(f"/proc/{pid}/stat").read().split(")")[-1][:3]
        self.assertFalse(alive)

    def test_a_job_goes_on_when_the_client_leaves(self):
        self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        c.close()
        d = self.login()
        self.assertIn("finished", self.wait_job(d, job))

    def test_the_log_has_the_start_and_the_end(self):
        server = self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN fail")
        self.wait_job(c, job)
        time.sleep(0.3)
        text = server.log_folder_text()
        self.assertIn(f"SITE job {job} started: fail", text)
        self.assertIn(f"SITE job {job} (fail ", text)
        self.assertIn("exit 3", text)


class OutputFileTests(SiteBase):
    """The numbers of the jobs start from 1 at every start of the server: the output files of before must not stop the new jobs, and are never
    overwritten. The reply says "started" only when the files are there."""

    def files(self, folder):
        return sorted(n for n in os.listdir(folder) if n.startswith("uftp-job-"))

    def leave(self, folder, *names):
        for name in names:
            with open(os.path.join(folder, name), "w") as f:
                f.write("of before")

    def test_after_a_restart_the_jobs_start(self):
        output_dir = os.path.join(self.work, "ftpjobs")
        os.mkdir(output_dir)
        first = self.server(SITE_COMMAND_OUTPUT_DIR_slow=output_dir)
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        self.assertIn("finished, exit 0", self.wait_job(c, job))
        c.close()
        first.stop()
        self.server(SITE_COMMAND_OUTPUT_DIR_slow=output_dir)                  # the numbers start again from 1
        c = self.login()
        second = self.run_job(c, "SITE RUN slow")
        self.assertNotEqual(second, job)
        self.assertIn("finished, exit 0", self.wait_job(c, second))
        with open(os.path.join(output_dir, "uftp-job-%d.out" % job)) as f:
            self.assertEqual(f.read(), "done\n")                             # the one of before is still there
        with open(os.path.join(output_dir, "uftp-job-%d.out" % second)) as f:
            self.assertEqual(f.read(), "done\n")

    def test_files_of_before_are_skipped_and_never_overwritten(self):
        self.server()
        self.leave(self.home, "uftp-job-1.out", "uftp-job-1.err", "uftp-job-2.err", "uftp-job-3.out")
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        self.assertEqual(job, 4)
        self.assertIn("finished, exit 0", self.wait_job(c, job))
        self.assertEqual(self.files(self.home), ["uftp-job-1.err", "uftp-job-1.out", "uftp-job-2.err", "uftp-job-3.out", "uftp-job-4.err", "uftp-job-4.out"])
        for name in ("uftp-job-1.out", "uftp-job-1.err", "uftp-job-2.err", "uftp-job-3.out"):
            with open(os.path.join(self.home, name)) as f:
                self.assertEqual(f.read(), "of before", name)                 # no half pair left behind either: no uftp-job-2.out, no uftp-job-3.err

    def test_a_link_in_the_place_of_a_file_is_skipped(self):
        self.server()
        target = os.path.join(self.work, "victim")
        self.leave(self.work, "victim")
        os.symlink(target, os.path.join(self.home, "uftp-job-1.out"))
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        self.assertEqual(job, 2)
        self.wait_job(c, job)
        with open(target) as f:
            self.assertEqual(f.read(), "of before")

    def test_the_files_are_there_when_the_reply_says_started(self):
        self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN sleepy")
        self.assertTrue(os.path.exists(os.path.join(self.home, "uftp-job-%d.out" % job)))
        self.assertTrue(os.path.exists(os.path.join(self.home, "uftp-job-%d.err" % job)))
        self.assertIn("running", c.cmd("SITE STATUS %d" % job)[1])

    def test_a_folder_that_can_not_be_written_is_an_error_at_once(self):
        if os.geteuid() == 0:
            self.skipTest("root writes everywhere")
        output_dir = os.path.join(self.work, "ftpjobs")
        os.mkdir(output_dir)
        self.server(SITE_COMMAND_OUTPUT_DIR_slow=output_dir)
        os.chmod(output_dir, 0o555)
        self.addCleanup(os.chmod, output_dir, 0o755)
        c = self.login()
        reply = c.cmd("SITE RUN slow")
        self.assertEqual(reply[0], 451, reply)                                 # not "250 started" and then "not started"
        self.assertNotIn("started", reply[1])
        os.chmod(output_dir, 0o755)
        self.assertEqual(self.files(output_dir), [])
        job = self.run_job(c, "SITE RUN slow")                                 # the place was given back: it can run now
        self.assertIn("finished, exit 0", self.wait_job(c, job))

    def test_the_other_clients_do_not_wait(self):
        self.server()
        c = self.login()
        other = self.login("other")
        start = time.monotonic()
        self.run_job(c, "SITE RUN sleepy")
        self.assertEqual(other.cmd("NOOP")[0], 200)
        self.assertLess(time.monotonic() - start, 2)


class OrderlyStopTests(SiteBase):

    def test_a_job_in_progress_is_waited_for(self):
        server = self.server()
        c = self.login()
        job = self.run_job(c, "SITE RUN slow")
        os.kill(server.process.pid, signal.SIGTERM)
        start = time.monotonic()
        self.assertIn(server.process.wait(15), CLEAN_EXIT)
        self.assertGreater(time.monotonic() - start, 1.0)                  # it waited for the 3 seconds
        with open(os.path.join(self.home, f"uftp-job-{job}.out")) as f:
            self.assertEqual(f.read(), "done\n")

    def test_after_the_grace_the_job_is_stopped(self):
        server = self.server(SHUTDOWN_GRACE_SECONDS=1)
        c = self.login()
        self.run_job(c, "SITE RUN sleepy")
        time.sleep(0.3)
        os.kill(server.process.pid, signal.SIGTERM)
        self.assertIn(server.process.wait(10), CLEAN_EXIT)
        time.sleep(0.3)
        self.assertEqual(subprocess.run(["pgrep", "-f", self.scripts["sleepy"]], capture_output=True, text=True).stdout.split(), [])


class StartupTests(SiteBase):

    def stops(self, **config):
        settings = {"MAXIMUM_LOG_FILES": 1}
        settings.update(config)
        server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config=settings)
        self.addCleanup(server.stop)
        try:
            status = server.run_until_exit(timeout=4)
        except subprocess.TimeoutExpired:
            self.fail(f"the server started with {config}")
        self.assertNotEqual(status, 0)
        server.stop()

    def test_a_command_that_is_not_usable_stops_the_server(self):
        plain = os.path.join(self.work, "plain.txt")
        with open(plain, "w") as f:
            f.write("x")
        os.chmod(plain, 0o644)
        writable = os.path.join(self.work, "writable.sh")
        shutil.copy(self.scripts["fail"], writable)
        os.chmod(writable, 0o757)
        self.stops(SITE_COMMAND_a="relative.sh")
        self.stops(SITE_COMMAND_a=os.path.join(self.work, "missing.sh"))
        self.stops(SITE_COMMAND_a=plain)
        self.stops(SITE_COMMAND_a=self.work)
        self.stops(SITE_COMMAND_a=writable)

    def test_an_output_directory_must_exist_and_belong_to_a_configured_command(self):
        self.stops(SITE_COMMAND_a=self.scripts["fail"], SITE_COMMAND_OUTPUT_DIR_a=os.path.join(self.work, "missing"))
        self.stops(SITE_COMMAND_a=self.scripts["fail"], SITE_COMMAND_OUTPUT_DIR_a=self.scripts["fail"])
        self.stops(SITE_COMMAND_OUTPUT_DIR_unknown=os.path.join(self.work, "missing"))

    def test_the_names_and_the_numbers_are_checked(self):
        self.stops(SITE_COMMAND_Backup=self.scripts["fail"])              # capitals
        self.stops(SITE_COMMAND_a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s=self.scripts["fail"])   # too long
        for key, value in (("SITE_COMMAND_TIMEOUT_SECONDS", 0), ("SITE_COMMAND_TIMEOUT_SECONDS", 90000), ("SITE_COMMAND_MAX_OUTPUT_MB", 0), ("SITE_COMMAND_MAX_PARALLEL", 0),
                           ("SITE_COMMAND_MAX_PARALLEL", 17)):
            self.stops(**{"SITE_COMMAND_a": self.scripts["fail"], key: value})

    def test_run_is_not_part_of_all(self):
        server = UFTPTestServer(port=PORT + 1, idle_timeout=60, extra_config={"MAXIMUM_LOG_FILES": 1, "SITE_COMMAND_x": self.scripts["fail"], "PERMISSIONS_0": "all"})
        self.addCleanup(server.stop)
        server.start()
        c = FtpControl(PORT + 1, server.user, server.password)
        self.addCleanup(c.close)
        self.assertEqual(c.cmd("SITE RUN x")[0], 550)


if __name__ == "__main__":
    unittest.main()
