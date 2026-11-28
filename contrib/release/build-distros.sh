#!/bin/sh
# Builds the .deb in clean containers, one for each distribution (a package built on a newer system does not start on an older one), installs it in
# another clean container, logs in and transfers a file, upgrades it and removes it.   build-distros.sh [IMAGE...]
set -eu

root=$(CDPATH="" cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
images=${*:-"debian:12 debian:13 ubuntu:22.04 ubuntu:24.04"}
version=$(sed -n 's/^#define UFTP_SERVER_VERSION *"v\([0-9.]*\).*/\1/p' ftpServer.h)
# ARCH names the packages of another architecture, built with the emulation of Docker (for example arm64); with DOCKER_OPTIONS
# "--platform linux/arm64" the container is of that architecture and dpkg names the file with it.
arch=${ARCH:-}
run="docker run --rm ${DOCKER_OPTIONS:-}"

command -v docker >/dev/null 2>&1 || { echo "build-distros: docker is needed" >&2; exit 1; }

for image in $images; do
    name=$(echo "$image" | tr -d ':')
    out="dist/$name${arch:+-$arch}"
    package="${version}-1~$name"
    mkdir -p "$out"

    echo "==> $image: building $package"
    tar --exclude=./.git --exclude=./dist --exclude='*.o' -cf - . | $run -i -v "$root/$out:/out" -e PACKAGE_VERSION="$package" -e OWNER="$(id -u):$(id -g)" "$image" sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq build-essential libssl-dev libpam0g-dev dpkg-dev >/dev/null 2>&1
        mkdir /src && cd /src && tar -xf -
        OUTPUT_DIR=/out ./packaging/debian/build-deb.sh 2>/dev/null
        chown -R "$OWNER" /out'

    echo "==> $image: installing in a clean container"
    $run -v "$root/$out:/out:ro" -e PACKAGE="$package" "$image" sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq curl openssl >/dev/null 2>&1
        deb="/out/uftpserver_${PACKAGE}_$(dpkg --print-architecture).deb"
        apt-get install -y -qq --no-install-recommends "$deb" >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; exit 1; }
        uFTP --version
        test "$(stat -c %U:%G:%a /etc/uftp/uftpd.cfg)" = root:uftp:640
        test "$(stat -c %U:%G:%a /etc/uftp/tls/key.pem)" = root:uftp:640

        # a user, and the server as the unprivileged user
        hash=$(echo secret | uFTP --hash-password --iterations 1000)
        install -d -o uftp -g uftp /srv/ftp/u /var/log/uftp /run/uftp
        printf "USER_0 = u\nPASSWORD_0 = %s\nHOME_0 = /srv/ftp/u/\n" "$hash" >> /etc/uftp/uftpd.cfg
        sed -i "s/^FTP_PORT = 21$/FTP_PORT = 2121/" /etc/uftp/uftpd.cfg
        # Check the installed defaults from outside the configuration directory.
        cd /
        su -s /bin/sh uftp -c "uFTP --check" >/tmp/check || { cat /tmp/check; exit 1; }
        su -s /bin/sh uftp -c "exec uFTP" >/tmp/log 2>&1 &
        server=$!
        sleep 1
        echo hello > /tmp/f
        curl -sS -k --ssl-reqd -u u:secret -T /tmp/f ftp://127.0.0.1:2121/f
        test "$(curl -sS -k --ssl-reqd -u u:secret ftp://127.0.0.1:2121/f)" = hello
        uftpctl status
        uftpctl --config /etc/uftp/uftpd.cfg reload

        # PAM: built in, off. A user of the system does not get in; with ENABLE_PAM_AUTH = true and root (pam-system-users.conf) it does
        test -f /etc/pam.d/uftpserver && dpkg -L uftpserver | grep -q examples/systemd/pam-system-users.conf      # (the docker images of ubuntu do not write /usr/share/doc)
        useradd -m -s /bin/sh alice && echo "alice:alicepw" | chpasswd
        ! curl -sS -k --ssl-reqd -u alice:alicepw ftp://127.0.0.1:2121/ >/dev/null 2>&1
        kill $server; sleep 2
        sed -i "s/^ENABLE_PAM_AUTH = false$/ENABLE_PAM_AUTH = true/" /etc/uftp/uftpd.cfg
        sed -i "s/^FTP_PORT = 2121$/FTP_PORT = 2122/" /etc/uftp/uftpd.cfg
        uFTP --check >/tmp/check || { cat /tmp/check; exit 1; }
        uFTP >/tmp/log 2>&1 &
        server=$!
        sleep 1
        curl -sS -k --ssl-reqd -u alice:alicepw -T /tmp/f ftp://127.0.0.1:2122/mine
        test "$(stat -c %U /home/alice/mine)" = alice
        ! curl -sS -k --ssl-reqd -u alice:wrong ftp://127.0.0.1:2122/ >/dev/null 2>&1
        test "$(curl -sS -k --ssl-reqd -u u:secret ftp://127.0.0.1:2122/f)" = hello            # the users of the file still log in
        echo "root:rootpw" | chpasswd
        ! curl -sS -k --ssl-reqd -u root:rootpw ftp://127.0.0.1:2122/ >/dev/null 2>&1         # BLOCK_USER_0 = root
        kill $server; sleep 2
        sed -i "/^BLOCK_USER_0 = root$/d" /etc/uftp/uftpd.cfg                                 # who really wants it
        uFTP >/tmp/log 2>&1 &
        server=$!
        sleep 1
        curl -sS -k --ssl-reqd -u root:rootpw ftp://127.0.0.1:2122/ >/dev/null
        echo "BLOCK_USER_0 = root" >> /etc/uftp/uftpd.cfg
        kill $server; sleep 2
        sed -i "s/^ENABLE_PAM_AUTH = true$/ENABLE_PAM_AUTH = false/;s/^FTP_PORT = 2122$/FTP_PORT = 2121/" /etc/uftp/uftpd.cfg
        su -s /bin/sh uftp -c "exec uFTP" >/tmp/log 2>&1 &
        server=$!
        sleep 1

        # the same package again (an upgrade): the configuration and the certificate stay
        echo "# changed here" >> /etc/pam.d/uftpserver
        before=$(md5sum /etc/uftp/uftpd.cfg /etc/uftp/tls/*.pem /etc/pam.d/uftpserver)
        dpkg -i "$deb" >/dev/null 2>&1
        test "$before" = "$(md5sum /etc/uftp/uftpd.cfg /etc/uftp/tls/*.pem /etc/pam.d/uftpserver)"
        test "$(stat -c %U:%G:%a /etc/uftp/uftpd.cfg)" = root:uftp:640

        # removed: the files of the users stay; purged: the configuration goes
        kill $server 2>/dev/null || true
        dpkg -r uftpserver >/dev/null 2>&1
        test -f /etc/uftp/uftpd.cfg && test -f /srv/ftp/u/f
        dpkg -P uftpserver >/dev/null 2>&1
        test ! -e /etc/uftp/uftpd.cfg && test ! -e /etc/pam.d/uftpserver && test -f /srv/ftp/u/f && test -f /etc/uftp/tls/key.pem
        echo "==> all right"'
done
ls dist/*/uftpserver_"${version}"-1~*.deb
