#!/bin/sh
# Builds the RPM in clean containers, one for each distribution, installs it in another clean container, starts the server as the
# unprivileged user "uftp", logs in and transfers a file, reads the status with uftpctl and removes the package.   build-rpm.sh [IMAGE...]
#   ARCH=aarch64 DOCKER_OPTIONS="--platform linux/arm64" build-rpm.sh rockylinux:9 rockylinux:10
set -eu

root=$(CDPATH="" cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
images=${*:-"rockylinux:9 rockylinux:10"}
version=$(sed -n 's/^#define UFTP_SERVER_VERSION *"v\([0-9.]*\).*/\1/p' ftpServer.h)
[ -n "$version" ] || { echo "build-rpm: no version in ftpServer.h" >&2; exit 1; }
arch=${ARCH:-x86_64}
run="docker run --rm ${DOCKER_OPTIONS:-}"

command -v docker >/dev/null 2>&1 || { echo "build-rpm: docker is needed" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

mkdir -p "$work/uftpserver-$version"
tar --exclude=./.git --exclude=./dist --exclude='*.o' --exclude=./build -cf - . | tar -xf - -C "$work/uftpserver-$version"
tar -czf "$work/uftpserver-$version.tar.gz" -C "$work" "uftpserver-$version"
cp packaging/rpm/uftpserver.spec "$work/"

for image in $images; do
    name=$(echo "$image" | tr -d ':.')
    out="dist/rpm/$name-$arch"
    mkdir -p "$out"

    echo "==> $image ($arch): building"
    $run -v "$work:/src:ro" -v "$root/$out:/out" -e VERSION="$version" -e OWNER="$(id -u):$(id -g)" "$image" sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        dnf install -y rpm-build gcc make openssl-devel pam-devel systemd-rpm-macros tar gzip >/dev/null 2>&1
        mkdir -p ~/rpmbuild/SOURCES ~/rpmbuild/SPECS
        cp /src/uftpserver-*.tar.gz ~/rpmbuild/SOURCES/
        cp /src/uftpserver.spec ~/rpmbuild/SPECS/
        rpmbuild -ba --define "pkgversion $VERSION" ~/rpmbuild/SPECS/uftpserver.spec >/tmp/rpmbuild.log 2>&1 || { cat /tmp/rpmbuild.log; exit 1; }
        cp ~/rpmbuild/RPMS/*/*.rpm /out/
        chown -R "$OWNER" /out'

    echo "==> $image ($arch): installing"
    $run -v "$root/$out:/out:ro" "$image" sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        dnf install -y openssl systemd >/dev/null 2>&1
        rpm -Uvh /out/uftpserver-*.rpm >/dev/null
        rpm -q uftpserver || exit 1
        uFTP --version
        test "$(stat -c %U:%G:%a /etc/uftp/uftpd.cfg)" = root:uftp:640
        test -f /etc/uftp/tls/cert.pem
        hash=$(echo secret | uFTP --hash-password --iterations 1000)
        install -d -o uftp -g uftp /srv/ftp/u /var/log/uftp /run/uftp
        printf "USER_0 = u\nPASSWORD_0 = %s\nHOME_0 = /srv/ftp/u/\n" "$hash" >> /etc/uftp/uftpd.cfg
        sed -i "s/^FTP_PORT = 21$/FTP_PORT = 2121/" /etc/uftp/uftpd.cfg
        cd /
        su -s /bin/sh uftp -c "uFTP --check" >/tmp/check 2>&1 || { cat /tmp/check; exit 1; }
        su -s /bin/sh uftp -c "exec uFTP" >/tmp/log 2>&1 &
        server=$!
        sleep 2
        echo hello > /tmp/f
        curl -sS -k --ssl-reqd -u u:secret -T /tmp/f ftp://127.0.0.1:2121/f || { cat /tmp/log; exit 1; }
        test "$(curl -sS -k --ssl-reqd -u u:secret ftp://127.0.0.1:2121/f)" = hello
        uftpctl status
        uftpctl --config /etc/uftp/uftpd.cfg reload
        kill $server; sleep 1
        rpm -e uftpserver
        echo "==> all right"'

    echo "==> $image ($arch): package in $out"
done
