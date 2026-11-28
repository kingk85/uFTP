# Hook: users in PostgreSQL (example to adapt)

**Not tried against a real PostgreSQL server in the uFTP suite**: the logic is tested with a stand-in `psql`. Try it with your server first.

```sql
CREATE TABLE uftp_users (name text PRIMARY KEY, password_hash text NOT NULL, home text NOT NULL, enabled boolean NOT NULL DEFAULT true,
  readonly boolean, permissions text, max_connections int, max_download_speed int, max_upload_speed int,
  owner_user text, owner_group text, allow_from text, deny_from text, umask text);
CREATE ROLE uftp LOGIN PASSWORD '...';  GRANT SELECT ON uftp_users TO uftp;         -- the hook only reads
```

`~/.pg_service.conf` of the user of uFTP (`0600`): `[uftp]` with `host=`, `dbname=`, `user=`, `password=`. The password never goes on a command line.

- The name of the client reaches the query as a **psql variable** (`-v name=...`, `WHERE name = :'name'`), which psql quotes by itself; the script also accepts only `[A-Za-z0-9._@-]` up to 64 characters.
- The hashes are the ones of `uFTP --hash-password`.
- No answer in 4 seconds, or `psql` fails: exit `3` (not available), the users of `uftpd.cfg` still log in.
