# uFTP as a service, without root (systemd)

`uftp.service` runs uFTP as the user `uftp`, with only the privilege to open port 21 and with the disk read-only except the folder of the FTP users.
It is a way to **start** uFTP: the program is the same, and as root it keeps working as before.

```bash
# 1. the user, the folders, the program and the files
sudo useradd --system --home-dir /srv/ftp --shell /usr/sbin/nologin uftp
sudo install -d -o uftp -g uftp /srv/ftp /srv/ftp/ftpuser
sudo install -d -m 750 -o root -g uftp /etc/uftp
sudo install -m 755 build/uFTP /usr/local/sbin/uFTP
sudo install -m 640 -o root -g uftp contrib/systemd/uftpd.cfg /etc/uftp/uftpd.cfg
sudo install -m 644 contrib/systemd/uftp.service /etc/systemd/system/uftp.service
```

Enable the three account lines in `/etc/uftp/uftpd.cfg` and set the password before starting. With OpenSSL, generate a hash using `/usr/local/sbin/uFTP --hash-password` and configure the certificate and private key.

```bash
sudoedit /etc/uftp/uftpd.cfg
sudo systemctl daemon-reload
sudo systemctl enable --now uftp
systemctl status uftp
journalctl -u uftp
```

## Write access for SITE RUN jobs

The unit keeps the filesystem read-only with `ProtectSystem=strict`, even when it runs as root. Writable locations include paths listed by `ReadWritePaths`, the log and runtime directories, and the private temporary directories from `PrivateTmp=yes`. A `SITE RUN` script or backup job that writes elsewhere, for example when `mktemp` creates a file under `/backup`, fails with `Read-only file system`.

The same applies to the home of an FTP user that publishes a web site (for example `HOME_n = /var/www/example/public_html`):
`PERMISSIONS_n = all` gives the FTP permissions, but the service needs the directory in `ReadWritePaths` to create files or
directories there. Add it together with the job directories.

Add each job output and temporary-file directory to the existing `ReadWritePaths` list in a systemd drop-in. Keep all the paths already listed. For example, to allow `/backup`:

```bash
sudo systemctl edit uftp
```

Add or extend the service section:

```ini
[Service]
ReadWritePaths=/srv/ftp /backup
```

Then apply the change:

```bash
sudo systemctl daemon-reload
sudo systemctl restart uftp
```

The directory must exist and its filesystem must be mounted read-write. When the service runs as `uftp`, that account also needs Unix write and search permission on the directory. Do not allow `/` as a writable path, because that removes the filesystem write restriction.

Logging in system users with PAM (`ENABLE_PAM_AUTH`) and giving new files to another owner (`USER_NAME_OWNER_n`) need root. For the Debian package, `pam-system-users.conf` is a drop-in for both cases. It runs the service as root with a limited capability set. Read it before installing it.
Certificates: copy the certificate and key to `/etc/uftp/tls` with mode `640`, owner `root`, group `uftp` (the directory must be searchable by `uftp`), then run `systemctl reload uftp` when they are renewed (`contrib/certbot/` has a hook).
Documentation: https://www.uftpserver.com/docs/systemd/
