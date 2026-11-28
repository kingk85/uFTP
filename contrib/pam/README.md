# PAM service for uFTP

When `ENABLE_PAM_AUTH = true`, uFTP uses the PAM service **`sudo`** by default if `PAM_SERVICE_NAME` is not set. That makes the policy of `/etc/pam.d/sudo` decide who can log in
to the FTP server. PAM itself is off by default. It is clearer and safer to give uFTP its own service:

```bash
sudo install -m 644 contrib/pam/uftp /etc/pam.d/uftp     # Debian and Ubuntu; on Red Hat and Fedora write auth/account lines with "include system-auth"
```
and in `uftpd.cfg`:
```ini
ENABLE_PAM_AUTH = true
PAM_SERVICE_NAME = uftp
```
The service name is a word (letters, digits, `-`, `_`, `.`). It needs a build with PAM (`make ENABLE_PAM_SUPPORT="-D PAM_SUPPORT_ENABLED" PAM_AUTH_LIB="-lpam"`) and root: see
[Run without root](https://www.uftpserver.com/docs/run-without-root/). **The Debian and Ubuntu package** has PAM built in and off, and installs this file as `/etc/pam.d/uftpserver` (`PAM_SERVICE_NAME = uftpserver` in its
configuration): set `ENABLE_PAM_AUTH = true`, and for the users of the system install `contrib/systemd/pam-system-users.conf` (in the package:
`/usr/share/doc/uftpserver/examples/systemd/`), which runs the service as root.
Documentation: https://www.uftpserver.com/docs/configuration/#users
