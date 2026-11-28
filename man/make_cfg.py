#!/usr/bin/env python3
"""Writes uftpd.cfg.5. test/test_man_pages.py checks that every option of the server is here."""
import os

GROUPS = [
    ("SERVER", [
        ("FTP_PORT", "21", "Port of the control connection (1 to 65535)."),
        ("FTP_SERVER_IP", "", "Accepted for the old files: the server listens on all the addresses."),
        ("SINGLE_INSTANCE", "false", "Only one server at a time on the system. The lock file is /run/uftp/uFTP.pid; the running user needs permission to create /run/uftp if it does not exist."),
        ("DAEMON_MODE", "false", "Run in the background. Not with systemd or in a container. Relative paths are then the ones of the folder of the start."),
        ("RESPAWN_PROCESS", "true", "A supervisor starts the server again if it stops. false with systemd."),
        ("SHUTDOWN_GRACE_SECONDS", "30", "After SIGTERM or SIGINT, how long the transfers in progress can go on. 0 = stop at once."),
        ("USERS_FILE", "", "A file with more users, in the same format."),
        ("CONTROL_SOCKET", "", "The local socket of uftpctl(8): an absolute path. Not set = off."),
        ("HEALTH_PORT", "0", "HTTP port of /livez, /readyz and /metrics (for Prometheus). 0 = off. There is no password."),
        ("HEALTH_LISTEN_ADDRESS", "127.0.0.1", "The address of those pages."),
    ]),
    ("LIMITS", [
        ("MAXIMUM_ALLOWED_FTP_CONNECTION", "10", "Clients together."),
        ("MAX_CONNECTION_NUMBER_PER_IP", "4", "Connections of one address together. 0 = no limit."),
        ("MAX_CONNECTION_PER_ACCOUNT", "0", "Sessions of one user together. 0 = no limit. Also for a user: MAX_CONNECTION_PER_ACCOUNT_n."),
        ("MAX_CONNECTION_RATE_PER_IP", "0", "New connections of one address in a minute. 0 = no limit."),
        ("MAX_CONNECTION_TRY_PER_IP", "3", "Failed logins before the address is blocked for 5 minutes. 0 = never."),
        ("IDLE_MAX_TIMEOUT", "3600", "Seconds of inactivity before a client is closed. 0 = never."),
        ("LOGIN_TIMEOUT", "60", "Seconds to complete the login. 0 = no limit."),
        ("MAX_DOWNLOAD_SPEED", "0", "KB/s of a user that has no value of its own. 0 = no limit."),
        ("MAX_UPLOAD_SPEED", "0", "The same for the uploads."),
        ("MIN_FREE_SPACE_MB", "0", "Uploads are refused (452) when the free space of the disk is below. 0 = no check."),
        ("HASH_MAX_SIZE_MB", "256", "The biggest file of HASH and of the X checksums. 0 = the commands are off."),
        ("UMASK", "", "Octal, from 000 to 077: the permissions that new files and directories do not have. Not set = the umask of the process. Also UMASK_n."),
    ]),
    ("NETWORK", [
        ("RANDOM_PORT_START", "10000", "First port of the passive data connections."),
        ("RANDOM_PORT_END", "50000", "The last one."),
        ("SERVER_IP", "", "The address that PASV tells the clients, with commas (192,0,2,10): behind a NAT."),
        ("PASV_PROMISCUOUS", "false", "Accept data connections from other addresses than the one of the control connection."),
    ]),
    ("TLS", [
        ("CERTIFICATE_PATH", "cert.pem", "The certificate, with its chain. Read again with SIGHUP."),
        ("PRIVATE_CERTIFICATE_PATH", "key.pem", "The private key."),
        ("TLS_KEY_PASSWORD_FILE", "", "The file with the password of the key, if it is protected."),
        ("FORCE_TLS", "false", "Refuse logins without TLS."),
        ("TLS_MIN_VERSION", "1.2", "1.2 or 1.3."),
        ("TLS_CIPHERS", "HIGH:!aNULL:!MD5", "Ciphers of TLS 1.2, an OpenSSL list."),
        ("TLS_CIPHERSUITES", "", "Suites of TLS 1.3. Not set = the ones of OpenSSL."),
        ("TLS_REQUIRE_SESSION_REUSE", "true", "A data connection must resume the TLS session of its control connection."),
    ]),
    ("LOG", [
        ("LOG_FOLDER", "", "Folder of the logs."),
        ("MAXIMUM_LOG_FILES", "30",
         "Number of days to keep daily log files. Set to 0 to disable daily log files. "
         "Syslog, standard error logging and the transfer log are configured separately. "
         "Fatal errors can still be written to standard error."),
        ("SYSLOG_ENABLED", "false", "Write to syslog too."),
        ("SYSLOG_FACILITY", "ftp", "daemon, ftp, auth, authpriv, user, local0 to local7."),
        ("LOG_TO_STDERR", "false", "Write to standard error too."),
        ("XFERLOG_FILE", "", "Log of the transfers, in the xferlog format."),
    ]),
    ("AUTHENTICATION", [
        ("ENABLE_PAM_AUTH", "false", "The users of the system can log in with their password (a build with PAM; the Debian package has it). Every user with a password, unless the PAM service says otherwise: keep BLOCK_USER_0 = root. For the users of /etc/passwd the server needs root (the package has a drop-in for systemd, pam-system-users.conf)."),
        ("PAM_SERVICE_NAME", "sudo", "The PAM service: /etc/pam.d/ followed by this name. The Debian package sets uftpserver."),
        ("AUTH_HOOK", "", "A program that checks the users that the configuration does not know: absolute path, an executable that others can not write. It gets the name and the password on its standard input; exit 0 = accepted, 1 = refused, anything else = not available (refused). When it accepts it writes lines key=value: home= (required), owner_user=, owner_group=, permissions=, readonly=, max_connections=, max_download_speed=, max_upload_speed=, allow_from=, deny_from=, umask= (as the options of a user). A value that is not valid, a key given twice, more than 32 lines or 8 KB refuse the login."),
        ("AUTH_HOOK_TIMEOUT_SECONDS", "5", "Seconds before the hook process group is killed (1 to 60)."),
        ("AUTH_HOOK_MAX_PARALLEL", "4", "Maximum simultaneous hook processes (1 to 32)."),
    ]),
    ("SCRIPTS", [
        ("SITE_COMMAND_<name>", "", "One for each script: the program that SITE RUN name starts (absolute path, an executable that others can not write). The name: 1 to 32 characters of a-z, 0-9, _ and -; at most 32 scripts. The user needs the permission run."),
        ("SITE_COMMAND_OUTPUT_DIR_<name>", "", "One for each script: directory of the .out and .err files, absolute, existing and writable by uFTP. Not set = the user's home. If outside that home, the files can not be fetched over FTP. A name that has no SITE_COMMAND_<name> stops the server."),
        ("SITE_COMMAND_TIMEOUT_SECONDS", "600", "Then it is killed."),
        ("SITE_COMMAND_MAX_OUTPUT_MB", "1024", "Size of each of its output files."),
        ("SITE_COMMAND_MAX_PARALLEL", "2", "How many at the same time."),
    ]),
    ("USERS", [
        ("USER_n", "", "The name. n is any number: the users are read in increasing order, and the numbers need not be consecutive (0, 2 and 10 are three users). Every USER_n needs PASSWORD_n and HOME_n; the other options need their USER_n."),
        ("PASSWORD_n", "", "The password, or better its hash (uFTP --hash-password). Needed by every USER_n."),
        ("HOME_n", "", "The directory that the user can not leave. Needed by every USER_n."),
        ("USER_NAME_OWNER_n", "", "Owner of the new files; with the next one it also says what the user can read and write. Needs root."),
        ("GROUP_NAME_OWNER_n", "", "Group of the new files."),
        ("PERMISSIONS_n", "all", "list, download, upload, overwrite, delete, rename, mkdir, chmod, run (not in all), or none; with commas."),
        ("READ_ONLY_n", "false", "true is the same as PERMISSIONS_n = list,download. Do not set both options."),
        ("ALLOW_FROM_n", "", "Addresses and networks (192.0.2.0/24,2001:db8::/32) the user can log in from. Not set = from everywhere."),
        ("DENY_FROM_n", "", "And from where not: it wins."),
        ("MAX_CONNECTION_PER_ACCOUNT_n", "", "Sessions of this user together."),
        ("MAX_DOWNLOAD_SPEED_n", "", "KB/s, all the connections of the user together."),
        ("MAX_UPLOAD_SPEED_n", "", "The same for the uploads."),
        ("UMASK_n", "", "The UMASK of this user."),
        ("BLOCK_USER_n", "", "A name that can never log in, also with PAM and the hook. The sample files block root."),
    ]),
]


def escape(text):
    return text.replace("\\", "\\e").replace("-", "\\-")


out = ['.TH UFTPD.CFG 5 "2026-11-26" "uFTP 4.4" "File formats"', ".SH NAME", "uftpd.cfg \\- configuration of the uFTP server", ".SH DESCRIPTION",
       "One option in each line,", ".IR \"NAME\" \" = \" \"value\" .",
       "Spaces and tabs around the = do not matter, and the lines can end as in Windows. A line that starts with # is a comment.",
       "The spaces of a value are removed: a value with spaces needs double quotes (\\(dqmy folder\\(dq).",
       "A # after a value is part of the value, except after a number. The last line counts also without an end of line.",
       "The names are written in capitals; an option that is given twice counts the first time, and the log says so.",
       ".PP", "Numbers are whole numbers: a value such as abc or 30s stops the server (it was 0 before 4.4.0, which turned limits off). Boolean values are true and false.",
       "A list or an address that is not valid stops the server too; an option that is not known is written in the log.",
       "The server reads the file when it starts (SIGHUP reads the users again, and the TLS certificate):", ".B uFTP \\-\\-check", "tells what it would find.",
       "The default in parentheses is the one of an option that is not in the file."]
for title, options in GROUPS:
    out.append(".SH " + title)
    for name, default, text in options:
        out.append(".TP")
        if "<" in name:                                    # SITE_COMMAND_<name>: the part in italics is the one you choose
            prefix, variable = name.split("<")
            out.append(".BI %s %s" % (escape(prefix), escape(variable.rstrip(">"))))
        else:
            out.append(".BR %s%s" % (escape(name), ' " (' + escape(default) + ')"' if default else ""))
        out.append(escape(text))
out += [".SH EXAMPLE", ".nf", "USER_0 = backup", "PASSWORD_0 = $pbkdf2\\-sha256$100000$...", "HOME_0 = /srv/ftp/backup/", "PERMISSIONS_0 = list,upload", "ALLOW_FROM_0 = 192.0.2.0/24",
        "UMASK_0 = 027", ".fi", ".SH SEE ALSO", ".BR uFTP (8),", ".BR uftpctl (8)", ".br", "https://www.uftpserver.com/docs/configuration/"]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "uftpd.cfg.5"), "w") as f:
    f.write("\n".join(out) + "\n")
