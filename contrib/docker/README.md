# uFTP in Docker, without root

The image runs uFTP as the user `uftp` (uid 10001), not as root, on port 2121 inside the container (a normal user cannot open port 21).

From the root of the repository, build the image and prepare a private configuration for the first installation.

```bash
docker build -f contrib/docker/Dockerfile -t uftp .
mkdir -p "$HOME/.config/uftp"
export UFTP_DOCKER_CONFIG="$HOME/.config/uftp/uftpd.docker.cfg"
install -m 0600 contrib/docker/uftpd.cfg "$UFTP_DOCKER_CONFIG"
docker run --rm -it --entrypoint /usr/local/sbin/uFTP uftp --hash-password
```

Edit the file at `$UFTP_DOCKER_CONFIG`. Enable the three account lines and set `PASSWORD_0` to the generated hash. Give the container read access to the file before publishing the ports.

```bash
sudo chgrp 10001 "$UFTP_DOCKER_CONFIG"
chmod 0640 "$UFTP_DOCKER_CONFIG"
mkdir -p ftp-data tls
sudo chown 10001:10001 ftp-data tls
docker run -d --name uftp -p 21:2121 -p 40000-40100:40000-40100 \
  -v "$PWD/ftp-data:/srv/ftp" -v "$PWD/tls:/etc/uftp/tls" \
  --mount "type=bind,src=$UFTP_DOCKER_CONFIG,dst=/etc/uftp/uftpd.cfg,readonly" \
  uftp
```

TLS: a build with TLS needs a certificate to start. If `tls/` has no `cert.pem` and `key.pem`, the image makes a self-signed one at the first start (FTPS clients will not trust it): put your own there.
Passive FTP (a range of 10 to 20 ports is enough for a small server; each published port makes `docker stop` about 0.06 s slower): publish the **same** port numbers on the host as in the container, and set `SERVER_IP` to the address of the host (see `uftpd.cfg`).
`docker-compose.yml` uses the same configuration file, a read-only disk and no capabilities. To use Compose with a fresh data directory, run these commands from the repository root with `UFTP_DOCKER_CONFIG` still exported.

```bash
mkdir -p contrib/docker/ftp-data contrib/docker/tls
sudo chown 10001:10001 contrib/docker/ftp-data contrib/docker/tls
docker compose -f contrib/docker/docker-compose.yml up -d
```

[Docker documentation](https://www.uftpserver.com/docs/docker/)
