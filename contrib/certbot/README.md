# certbot for uFTP

The hook copies a renewed certificate and its key to a folder that uFTP can read and sends `SIGHUP`: the next connections use the new certificate, the open ones go on. If the new files are not valid uFTP keeps the certificate in use and writes why in its log.

1. Install the hook:

   ```bash
   sudo install -m 0755 contrib/certbot/uftp-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/uftp.sh
   ```

2. In `uftpd.cfg`:

   ```ini
   CERTIFICATE_PATH = /etc/uftp/tls/fullchain.pem
   PRIVATE_CERTIFICATE_PATH = /etc/uftp/tls/privkey.pem
   ```

3. Choose the certificate, once (the hook runs for every certificate of the host and ignores the others):

   ```bash
   sudo /etc/letsencrypt/renewal-hooks/deploy/uftp.sh /etc/letsencrypt/live/ftp.example.com
   ```

The key is installed `root:uftp`, mode `0640`. `UFTP_TLS_DIR`, `UFTP_GROUP` and `UFTP_RELOAD_CMD` change the folder, the group and the command. The default command is `systemctl kill --kill-whom=main -s HUP uftp.service` for the unit in `contrib/systemd`; for the Debian package, set `UFTP_RELOAD_CMD="systemctl kill --kill-whom=main -s HUP uftpserver.service"`. For a container, use `docker kill -s HUP uftp`; without systemd, use `pkill -HUP -x uFTP`. `certbot renew --dry-run` does not run deploy hooks.
