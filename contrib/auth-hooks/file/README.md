# Hook: users in a text file

`uftp-auth-file` keeps the users in one text file (name, hash of the password, home, attributes), changed with `add`, `remove` and `list`: **no restart of uFTP**.

```bash
sudo install -m 755 uftp-auth-file /usr/local/sbin/uftp-auth
echo 'users_file = /etc/uftp/hook-users' | sudo tee /usr/local/sbin/uftp-auth.conf
sudo uftp-auth add alice /srv/ftp/alice                       # asks the password
sudo uftp-auth add viewer /srv/ftp/photos readonly=1 max_download_speed=2048
echo 'AUTH_HOOK = /usr/local/sbin/uftp-auth' | sudo tee -a /etc/uftp/uftpd.cfg
```

- Passwords: PBKDF2-SHA256, 100,000 iterations, the format of `uFTP --hash-password`.
- The attributes are the ones of the contract (`readonly`, `permissions`, `max_connections`, `max_download_speed`, `max_upload_speed`, `owner_user`, `owner_group`, `allow_from`, `deny_from`, `umask`).
- The file is written whole and moved into place (`0600`), so a login never reads half of it.
- Risks: whoever can read the file has hashes to try to guess; whoever can write it chooses who logs in. Keep it `0600`.
