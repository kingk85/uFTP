# Scripts for `SITE RUN`: backups and database dumps

`SITE RUN <name> [parameter]` starts, in the background, one of the programs listed in `uftpd.cfg` (`SITE_COMMAND_<name> = /path/script`). These are examples to start from; **read the one you choose and adapt it**. See https://www.uftpserver.com/docs/site-run/.

| Script | Does | Parameter | Tested in the uFTP suite |
|---|---|---|---|
| `uftp-backup-folder` | a `tar.gz` of a folder of the user, on standard output | the folder, inside the folder of the user | **yes** (real `tar`) |
| `uftp-dump-mysql` | `mysqldump` of one database, compressed | the name of the database | the logic, with a stand-in `mysqldump`; **no real MySQL** |
| `uftp-dump-postgres` | `pg_dump` of one database, compressed | the name of the database | the logic, with a stand-in `pg_dump`; **no real PostgreSQL** |

What every script does (copy this when you write your own):

- **The parameter is hostile.** It is checked against a short list of allowed characters first, never put in a shell command line, and used as one argument. uFTP already refuses `-` at the start, `/` at the start and `..`; the script checks again for what it needs (a database name has no `/`, a folder stays inside the folder of the user).
- **Output on standard output** (the archive, the dump): uFTP puts it in `uftp-job-<id>.out` in the folder of the user, to download with `RETR`. Errors on standard error go in `uftp-job-<id>.err`. Exit status 0 only when everything worked (`set -o pipefail` where the shell has it, otherwise the status of each step is looked at).
- **Credentials never on a command line and never in `uftpd.cfg`**: in a file that only the user of uFTP can read (`/etc/uftp/mysql-dump.cnf`, `0600`), read with `--defaults-extra-file`.
- The script runs with the privileges of uFTP, with an empty environment (`PATH=/usr/bin:/bin`, `UFTP_JOB`, `UFTP_USER`, `UFTP_HOME`, `UFTP_CLIENT_IP`), in the folder of the user. Run uFTP **without root**.

```ini
# uftpd.cfg
SITE_COMMAND_backup = /usr/local/sbin/uftp-backup-folder
SITE_COMMAND_dump   = /usr/local/sbin/uftp-dump-mysql
USER_0 = alice
PERMISSIONS_0 = list,download,run
```

From a client (lftp): `quote SITE RUN backup photos`, the reply says the number of the job (`250 Job 7 started`), then `quote SITE STATUS 7` until it says `finished`, then `get uftp-job-7.out`. More recipes: https://www.uftpserver.com/docs/recipes/
