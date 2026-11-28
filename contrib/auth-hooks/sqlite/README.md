# Hook: users in a SQLite database

```bash
sudo install -m 755 uftp-auth-sqlite /usr/local/sbin/uftp-auth
echo 'database = /etc/uftp/users.db' | sudo tee /usr/local/sbin/uftp-auth.conf
sudo uftp-auth init
sudo uftp-auth add alice /srv/ftp/alice
sudo uftp-auth add viewer /srv/ftp/photos readonly=1 max_download_speed=2048
sudo uftp-auth disable alice          # takes effect at once, no restart
```

- The table `users` has `name`, `password_hash` (the format of `uFTP --hash-password`), `home`, `enabled` and the optional attributes of the contract. Your own tools can change it; the hook opens it **read only**.
- The queries use parameters (`?`): the name of the client can not change them, and it is checked against `^[A-Za-z0-9._@-]{1,64}$` anyway.
- The database file must be readable by the user of uFTP and by nobody else (`0600`): it holds the hashes. SQLite waits at most 2 seconds for a lock.
