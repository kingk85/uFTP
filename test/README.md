# uFTP tests

One command builds uFTP with OpenSSL and runs every test:

```
test/run_tests.sh
```

It needs `python3` (standard library only), `openssl`, `make` and a C compiler. Nothing
has to be configured and nothing is installed: every suite that needs a server starts its own throw-away
server on `127.0.0.1`, with a generated configuration, test users, self-signed certificate and FTP root in a
temporary directory that is removed at the end. Run it as a normal user, not as root. It takes about ten
minutes on a typical machine (the build and the TLS/timeout suites are the slow parts); the exit code is 0 only if
every test passed.

## Options

```
test/run_tests.sh --no-build           use the build/uFTP already built
test/run_tests.sh -v                   one line per test
test/run_tests.sh -k idle              only the tests whose name contains "idle"
test/run_tests.sh --only integration   only integration.py (a few seconds)
test/run_tests.sh --only suites        only the test_*.py suites
UFTP_BIN=/path/to/uFTP test/run_tests.sh --no-build    test another binary
```

## What is in here

| File | What it covers |
|---|---|
| `integration.py` | Functional and RFC checks against one shared server |
| `test_prot_during_transfer.py` | `PROT` in the middle of a transfer is for the next data connection |
| `test_rfc_compliance.py` | Reply codes, argument checks, path handling, FTP bounce, TLS rules |
| `test_server_resilience.py` | Timeouts, slow or vanishing clients, TLS shutdown, crashes, the log |
| `test_command_scenarios.py` | Permission denied, failing system calls, `FORCE_TLS`, lockout, IPv6 |
| `test_documentation.py` | `SECURITY.md` is in the root, tells how to report in private, has no placeholder or email by mistake (no server started) |
| `test_fail2ban.py` | the filter of `contrib/fail2ban/uftp.conf` against the log that a server really writes (skipped if `fail2ban-regex` is not installed) |
| `test_user_permissions.py` | `PERMISSIONS_n` and `READ_ONLY_n`: what each user may do (4.4.0) |
| `test_users_file.py` | `USERS_FILE` and `./uFTP --split-users` |
| `test_uftpctl_users.py` | `uftpctl adduser` and `passwd` |
| `test_users_reload.py` | `SIGHUP` and `uftpctl reload`: the users are read again |
| `test_rename_sequence.py` | `RNTO` comes right after `RNFR` |
| `test_review_findings.py` | Regression tests for the problems found in a review of the code (all fixed) |
| `test_second_review_findings.py` | Regression tests for a second review: the clock of the system that moves, `BLOCK_USER_n` with gaps, options without a value, uploads into a FIFO, TLS errors between clients, `ABOR` without a transfer, links to the configuration |
| `test_control_thread.py` | The control thread does not wait for a client with a slow command |
| `test_accept_and_root_home.py` | No free descriptors, many connections, permissions with `HOME = /` |
| `test_file_permissions.py` | File permissions in `HASH`/`X*`, `MFMT`, `DELE`, `RMD`, rename, `MLSD`; the group 0 |
| `test_input_parsing.py` | Last line of the configuration, command lines that are too long, `readonly=` of the hook |
| `test_tls_data_channel.py` | TLS session of the data connection, uploads that end with a TLS error, `lftp` |
| `test_configuration_checks.py` | Numbers, unknown options, permissions of the files, relative paths in daemon mode, small fixes |
| `test_large_files.py` | Files over 2 and 4 GB |
| `test_local_fixes.py` | `REST`, read errors, days of the log files, TLS handshake that never ends |
| `test_man_pages.py` | The manual pages have every option of the server |
| `test_minor_fixes.py` | A log that can not be written, the command line, a configuration that can not be read |
| `test_slow_jobs_full.py` | `HASH` and `STAT` when too many slow commands are in progress |
| `test_check.py` | `uFTP --check` |
| `test_certificate_reload.py` | `SIGHUP`: the certificate is read again without closing anybody; the certbot hook |
| `test_control_socket.py` | `CONTROL_SOCKET` and `uftpctl` |
| `test_health.py` | `HEALTH_PORT`: liveness, readiness, metrics |
| `test_interrupted_listing.py` | A listing whose data connection is closed by the client: `426`, and the session goes on |
| `test_active_mode.py` | `PORT` and `EPRT`: the server connects when the transfer command arrives; ports that refuse or do not answer |
| `test_interrupted_transfers.py` | A transfer that is interrupted leaves a line in the log |
| `test_key_password.py` | `TLS_KEY_PASSWORD_FILE`: a private key that is protected by a password |
| `test_address_table.py` | The tables of the addresses (failed logins, new connections), also in C with the sanitizers |
| `test_accept_limits.py` | A connection that is refused does not send anybody away from a full server |
| `test_password_jobs.py` | Hashed passwords in a thread of their own, with PAM and the hook |
| `test_umask.py` | `UMASK`, `UMASK_n` |
| `test_user_networks.py` | `ALLOW_FROM_n`, `DENY_FROM_n` |
| `test_worker_data_races.py` | The options of `LIST` while the data worker ends (the server stopped); descriptors of a worker that is stopped |
| `test_worker_stop.py` | A data worker that does not end at once (a disk that hangs) does not stop the other clients |
| `test_user_switch.py` | `USER` and `PASS` on a connection that is logged in already: transfer stopped, `REST`/`RNFR` dropped |
| `test_checksums.py` | `HASH`, `OPTS HASH`, `XCRC`, `XMD5`, `XSHA1`, `XSHA256`, `MFMT`, the cache and `HASH_MAX_SIZE_MB` |
| `test_speed_limits.py` | `MAX_DOWNLOAD_SPEED` / `MAX_UPLOAD_SPEED`, global and for each user, shared by the connections of a user |
| `test_tls_options.py` | `TLS_MIN_VERSION`, `TLS_CIPHERS`, `TLS_CIPHERSUITES`, `TLS_REQUIRE_SESSION_REUSE` |
| `test_pam_service.py` | `PAM_SERVICE_NAME`, too many PAM checks (only with `UFTP_PAM_BIN`) |
| `test_pam_container.py` | PAM login in a Docker container (only with `UFTP_PAM_BIN` and the test image) |
| `test_logging_sinks.py` | `XFERLOG_FILE` (xferlog format), `SYSLOG_ENABLED` (with a preloaded library that records the calls), `LOG_TO_STDERR` |
| `test_silent_log.py` | With the log off the server writes nothing on stdout, stderr or disk; `[FATAL]` lines and crash reports still appear |
| `test_slot_memory.py` | A slot that is not used holds almost no memory |
| `test_orderly_stop.py` | `SIGTERM` / `SIGINT` let the transfers in progress end (`SHUTDOWN_GRACE_SECONDS`) |
| `test_slow_commands.py` | Checksums, `STAT` of a path and the PAM check do not stop the other clients; replies stay in order |
| `test_auth_hook.py` | `AUTH_HOOK`: the contract in [https://www.uftpserver.com/docs/auth-hook/](https://www.uftpserver.com/docs/auth-hook/) |
| `test_auth_hook_examples.py` | The examples in `contrib/auth-hooks/` (file and SQLite with a real server; MySQL, PostgreSQL, LDAP, API with stand-ins); injection with hostile names |
| `test_site_run.py` | `SITE RUN` / `SITE STATUS`: the contract in [https://www.uftpserver.com/docs/site-run/](https://www.uftpserver.com/docs/site-run/) |
| `test_site_commands.py` | The scripts in `contrib/site-commands/` and the `lftp` / `curl` recipes, with real clients |
| `uftp_test_server.py`, `ftp_test_client.py` | The throw-away server and the raw FTP client used by the suites |

Every `test_*.py` file in this folder is picked up automatically. Environment-dependent suites
(PAM, Docker, fail2ban, IPv6) may be skipped at run time.

## Notes

- **Ports:** suites use multiple localhost ports. Each suite documents its default port and any
  environment variable for changing it in the docstring at the top of its file. Check those values
  before running the suites alongside other local services.
- **Skipped tests:** the IPv6 tests are skipped when `::1` is not available or the server is built
  without IPv6; the TLS tests when the server is built without OpenSSL.
- **A server by hand**, for debugging: `python3 test/uftp_test_server.py --port 2121` (users
  `username` / `password` and `tester2` / `tester2Password`).

## Sanitizer build

Set `OPTIMIZATION=-O1` for this build. Pass `-fsanitize=address` in `CFLAGSTEMP` when compiling and in `LIBS` when linking.

```
make OPTIMIZATION=-O1 \
     'CFLAGSTEMP=-c -Wall -I. -g -fno-omit-frame-pointer -fsanitize=address' \
     'ENABLE_OPENSSL_SUPPORT=-D OPENSSL_ENABLED' \
     'LIBS=-lpthread -lssl -lcrypto -fsanitize=address'
ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0:quarantine_size_mb=0 UFTP_BIN=build/uFTP python3 test/run_tests.py
```

Check that it is instrumented: `nm build/modules/connection.o | grep -c __asan` must be above zero.
The control channel waits with `epoll` on Linux; add `-D UFTP_USE_POLL` to `CFLAGSTEMP` to build the `poll()` version.

## Load tools (not part of the suite)

`load_test.py` (open connections in steps, with clients working), `load_scenarios.py` (`transfers`, `abuse`, `soak`), and
`fuzz_commands.py` (random and concurrent commands). See the docstring of each for the options.

## Comparison with other servers

`test/benchmark/bench_compare.py` measures uFTP, vsftpd, ProFTPD and Pure-FTPd, each in a Docker container.

`test_pam_container.py` tries the PAM login (`ENABLE_PAM_AUTH`) in a Docker container with a system user; it runs only with `UFTP_PAM_BIN=<uFTP built with PAM>` and the image `uftp-bench-uftp`, otherwise it is skipped.
