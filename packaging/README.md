# Packages

The package and its service are called **`uftpserver`**: Debian has another program, a multicast file transfer, in a package `uftp` with a `uftp.service`.

- `packaging/debian/build-deb.sh`: the `.deb` of this system, in `dist/`.
- `contrib/release/build-distros.sh`: one for each distribution, built and tried in clean containers (Docker): installation, TLS, a transfer, `uftpctl`, an upgrade, the removal. `ARCH=arm64 DOCKER_OPTIONS="--platform linux/arm64"` builds and tries arm64 (Debian 12/13, also Raspberry Pi OS 64-bit); `ARCH=armhf DOCKER_OPTIONS="--platform linux/arm/v7"` builds armhf (Raspberry Pi OS 32-bit; needs ARMv7, so a Raspberry Pi 2 or later, not a Pi 1 or Zero).
- `packaging/build-packages.sh`: all the packages of this version in one command, ready in `dist/<version>/` for the upload (`--no-deb`, `--no-rpm`, `--no-arm`, `--collect-only`).
- `packaging/rpm/uftpserver.spec` and `packaging/rpm/build-rpm.sh`: RPM for Rocky Linux and EL 9 and 10, x86_64 and aarch64, built and tried in clean containers (`ARCH=aarch64 DOCKER_OPTIONS="--platform linux/arm64"` for aarch64). The RPM has no SELinux policy: with SELinux enforcing, check the audit log and add a local policy if the service is refused.
- `contrib/apt/build-repo.sh`: a signed apt repository (`UFTP_APT_GPG_KEY`).

The packages of the 4.4.0 are in `dist/4.4.0/` (`.deb` for amd64, arm64 and armhf) and `dist/4.4.0/rpm/`, with `SHA256SUMS` in each folder.


## Signed APT and DNF repositories

`packaging/build-repositories.sh` makes `dist/repo/` from the packages in `dist/<version>/`: `apt/` (per suite and
architecture, with `Packages`, `Release`, signed `InRelease`/`Release.gpg`) and `rpm/` (per `el9`/`el10` and architecture, with the
packages signed and `repodata/`). The key: `GNUPGHOME` (default `~/.config/uftp-package-signing`), `UFTP_GPG_KEY` to choose the key.
If the FTP users publish a site in a web root outside `/srv/ftp`, add that folder to the service `ReadWritePaths` (see `contrib/systemd/README.md`); the FTP permissions do not make it writable for the service. The key fingerprint is written in `apt/README.txt` and `rpm/README.txt`. The private key stays there (keep a copy of it: the next releases are signed with it; if it is lost, every client has to download a new key); the public one is copied in the folder. Upload the folder `dist/repo/` in `public_html/` (it becomes `public_html/repo/apt` and `public_html/repo/rpm`), then the clients use
the commands in `apt/README.txt` and `rpm/README.txt` (the URLs are `https://www.uftpserver.com/repo/apt` and `.../repo/rpm`;
`REPO_URL` changes them).

## Build and upload by hand

`packaging/build-packages.sh` builds all the packages of this version (`.deb` amd64, arm64, armhf; RPM x86_64 and aarch64) and
leaves `dist/<version>/` with an `index.html` and a `SHA256SUMS`, ready for the upload. `--no-arm`, `--no-rpm` and
`--collect-only` make a partial run. The upload is by FTP or rsync, for example:

```bash
lftp -u USER ftp.example.com -e "mirror -R dist/4.4.0/ /public_html/downloads/packages/4.4.0/; bye"
```
