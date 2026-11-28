# Hook: users in MySQL or MariaDB (example to adapt)

**Not tried against a real MySQL server in the uFTP suite**: the logic (name check, answer, hash check, refusal when the client does not answer) is tested with a stand-in `mysql` program. Try it with your server before you rely on it.

```sql
CREATE TABLE uftp_users (name VARCHAR(64) PRIMARY KEY, password_hash VARCHAR(255) NOT NULL, home VARCHAR(255) NOT NULL, enabled TINYINT NOT NULL DEFAULT 1,
  readonly TINYINT, permissions VARCHAR(100), max_connections INT, max_download_speed INT, max_upload_speed INT,
  owner_user VARCHAR(64), owner_group VARCHAR(64), allow_from VARCHAR(1000), deny_from VARCHAR(1000), umask VARCHAR(4));
CREATE USER 'uftp'@'localhost' IDENTIFIED BY '...';  GRANT SELECT ON mydb.uftp_users TO 'uftp'@'localhost';   -- the hook only reads
```

`/etc/uftp/mysql.cnf` (`0600`, owned by the user of uFTP): `[client]` with `host`, `user`, `password`, `database`: the password never goes on a command line.
The hashes are the ones of `uFTP --hash-password`: `INSERT INTO uftp_users (name, password_hash, home) VALUES ('alice', '$pbkdf2-sha256$...', '/srv/ftp/alice');`

- **SQL injection:** the client chooses the name. The script accepts only `[A-Za-z0-9._@-]` up to 64 characters, a set with no quote, backslash or space, **before** it builds the query. Keep that check if you change the query.
- If MySQL does not answer in 4 seconds, or the `mysql` client fails, the hook exits with `3` (not available): nobody gets in through it, the users of `uftpd.cfg` still do.
