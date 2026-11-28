# fail2ban for uFTP

- `uftp.conf`: the filter (`/etc/fail2ban/filter.d/uftp.conf`). It reads the lines that uFTP writes for a failed login.
- `uftp.jail.conf`: an example jail (`/etc/fail2ban/jail.d/`). Set `logpath` to the folder in `LOG_FOLDER`; the file `uftpLog.current` always points at the log in use.

The filter is checked against the log of a real server by `test/test_fail2ban.py` (skipped if `fail2ban-regex` is not installed).
With `MAXIMUM_LOG_FILES = 0` there is no log file to read: use `SYSLOG_ENABLED` and point the jail at the journal, or keep the file log on.
