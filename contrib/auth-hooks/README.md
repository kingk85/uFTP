# Authentication hooks for uFTP: examples

`AUTH_HOOK` lets uFTP ask a program who may log in (see https://www.uftpserver.com/docs/auth-hook/). These are examples to start from. **Read the script you choose: it is short, and it is yours to adapt.**

| Folder | Users in | Needs | Tested in the uFTP suite |
|---|---|---|---|
| [`file/`](file/) | a text file, passwords as hashes | `python3` | **yes** |
| [`sqlite/`](sqlite/) | a SQLite database | `python3` (it has `sqlite3`) | **yes** |
| [`mysql/`](mysql/) | MySQL or MariaDB | `python3`, the `mysql` client | logic with a stand-in client; **not with a real server** |
| [`postgres/`](postgres/) | PostgreSQL | `python3`, the `psql` client | logic with a stand-in client; **not with a real server** |
| [`ldap/`](ldap/) | an LDAP directory (bind) | `python3`, `ldapwhoami` | logic with a stand-in client; **not with a real server** |
| [`api/`](api/) | a web API (JSON over HTTPS) | `python3` | logic with a local test server; **not with your API** |

## How they work (all the same)

- uFTP runs `hook auth` and writes the **name and the password on stdin**, two lines. The scripts answer with the **exit status** (`0` accepted, `1` refused, anything else = not available) and `key=value` lines on stdout (`home=`, `readonly=1`, `permissions=`...).
- Each script reads a small file with its settings next to it: `<script>.conf`, lines `key = value` (the environment of a hook is empty on purpose). Keep it `chmod 600` and owned by the user of uFTP if it holds a secret.
- **The name that comes from the client is hostile.** Every script checks it against `^[A-Za-z0-9._@-]{1,64}$` **before anything else** and refuses the rest; the database examples also use parameters or quoting that the client can not escape. Keep that check if you change a script.
- **Passwords are stored as hashes**, in the same format as `uFTP --hash-password` (`$pbkdf2-sha256$100000$salt$hash`, as in passlib): you can paste what uFTP prints into the database. The check takes the same time for a name that does not exist (a dummy hash), so the time does not tell which names exist.
- Nothing secret on a command line: the password only travels on stdin (to the script, and from the script to `ldapwhoami`).
- Make the script **owned by root or the user of uFTP and not writable by others** (uFTP refuses to start with a hook that anybody can change), and give it a **short time** (`AUTH_HOOK_TIMEOUT_SECONDS`): a database that does not answer must not hold a login for long.

## Install (any of them)

```bash
sudo install -m 755 file/uftp-auth-file /usr/local/sbin/uftp-auth
sudo install -m 600 file/uftp-auth-file.conf.example /usr/local/sbin/uftp-auth.conf   # then edit it
sudo uftp-auth add alice /srv/ftp/alice                    # the file and sqlite examples have a few commands to manage users
# uftpd.cfg:
AUTH_HOOK = /usr/local/sbin/uftp-auth
```

The users of `uftpd.cfg` (for example an administrator) keep working even if the database is down: the hook is only called for names that nobody else knows.
