#!/bin/sh
# Builds the .deb in dist/. The package and the service are "uftpserver": Debian has another program in a package "uftp".
# Built with TLS and with PAM (off: ENABLE_PAM_AUTH = false in the configuration).
# Needs: gcc, make, libssl-dev, libpam0g-dev, dpkg-dev. The package depends on the libraries of the system that builds it.
set -eu

root=$(CDPATH="" cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

version=$(sed -n 's/^#define UFTP_SERVER_VERSION *"v\([0-9.]*\).*/\1/p' ftpServer.h)
[ -n "$version" ] || { echo "build-deb: no version in ftpServer.h" >&2; exit 1; }
for tool in dpkg-deb dpkg-shlibdeps gcc make gzip; do
    command -v "$tool" >/dev/null 2>&1 || { echo "build-deb: $tool is needed" >&2; exit 1; }
done

arch=${DEB_ARCH:-$(dpkg --print-architecture)}
package_version=${PACKAGE_VERSION:-${version}-1}
output=${OUTPUT_DIR:-dist}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
stage=$work/stage

# in a copy: the sources and their objects are not touched
mkdir -p "$work/src" "$output"
tar --exclude=./.git --exclude=./dist --exclude='*.o' --exclude=./build/uFTP --exclude=./build/uftpctl -cf - . | tar -xf - -C "$work/src"
mkdir -p "$work/src/build/modules"
make -C "$work/src" CFLAGSTEMP="-c -Wall -I. -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE" ENABLE_OPENSSL_SUPPORT="-D OPENSSL_ENABLED" \
    ENABLE_PAM_SUPPORT="-D PAM_SUPPORT_ENABLED" PAM_AUTH_LIB="-lpam" \
    LIBS="-lpthread -lssl -lcrypto -pie -Wl,-z,relro,-z,now" >/dev/null
strip "$work/src/build/uFTP" "$work/src/build/uftpctl"

install -d "$stage/DEBIAN" "$stage/usr/share/doc/uftpserver/examples" "$stage/usr/share/man/man8" "$stage/usr/share/man/man5"
install -D -m 0755 "$work/src/build/uFTP" "$stage/usr/sbin/uFTP"
install -D -m 0755 "$work/src/build/uftpctl" "$stage/usr/sbin/uftpctl"
install -D -m 0640 packaging/debian/uftpd.cfg "$stage/etc/uftp/uftpd.cfg"
install -D -m 0644 contrib/systemd/uftp.service "$stage/usr/lib/systemd/system/uftpserver.service"
install -D -m 0644 contrib/pam/uftp "$stage/etc/pam.d/uftpserver"
install -D -m 0644 contrib/systemd/pam-system-users.conf "$stage/usr/share/doc/uftpserver/examples/systemd/pam-system-users.conf"
sed -i 's|/usr/local/sbin/uFTP|/usr/sbin/uFTP|; s|journalctl -u uftp|journalctl -u uftpserver|; s|systemctl restart uftp|systemctl restart uftpserver|' "$stage/usr/lib/systemd/system/uftpserver.service"
install -D -m 0644 contrib/fail2ban/uftp.conf "$stage/usr/share/doc/uftpserver/examples/fail2ban/uftp.conf"
install -D -m 0644 contrib/fail2ban/uftp.jail.conf "$stage/usr/share/doc/uftpserver/examples/fail2ban/uftp.jail.conf"
install -D -m 0755 contrib/certbot/uftp-deploy-hook.sh "$stage/usr/share/doc/uftpserver/examples/certbot/uftp-deploy-hook.sh"
install -m 0644 contrib/certbot/README.md "$stage/usr/share/doc/uftpserver/examples/certbot/README.md"
install -m 0644 packaging/debian/uftpd.cfg "$stage/usr/share/doc/uftpserver/examples/uftpd.cfg"
(git ls-files contrib/auth-hooks contrib/site-commands 2>/dev/null || find contrib/auth-hooks contrib/site-commands -type f ! -path '*__pycache__*') | while read -r file; do
    mode=0644; [ ! -x "$file" ] || mode=0755
    install -D -m $mode "$file" "$stage/usr/share/doc/uftpserver/examples/${file#contrib/}"
done
for page in uFTP.8 uftpctl.8; do gzip -9 -n -c "man/$page" > "$stage/usr/share/man/man8/$page.gz"; done
gzip -9 -n -c man/uftpd.cfg.5 > "$stage/usr/share/man/man5/uftpd.cfg.5.gz"
chmod 0644 "$stage"/usr/share/man/man?/*
install -m 0644 README.md SECURITY.md "$stage/usr/share/doc/uftpserver/"
install -m 0644 packaging/debian/copyright "$stage/usr/share/doc/uftpserver/copyright"
printf "/etc/uftp/uftpd.cfg\n/etc/pam.d/uftpserver\n" > "$stage/DEBIAN/conffiles"
for script in postinst prerm postrm; do install -m 0755 "packaging/debian/$script" "$stage/DEBIAN/$script"; done

mkdir -p "$work/shlibs/debian"
printf 'Source: uftpserver\n\nPackage: uftpserver\nArchitecture: any\n' > "$work/shlibs/debian/control"
depends=$(cd "$work/shlibs" && dpkg-shlibdeps -O -e"$stage/usr/sbin/uFTP" -e"$stage/usr/sbin/uftpctl" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
[ -n "$depends" ] || { echo "build-deb: the libraries are not known" >&2; exit 1; }

cat > "$stage/DEBIAN/control" <<CONTROL
Package: uftpserver
Version: ${package_version}
Architecture: ${arch}
Maintainer: ${MAINTAINER:-Ugo Cirmignani <kingk85@users.noreply.github.com>}
Installed-Size: $(du -sk "$stage" | awk '{print $1}')
Depends: ${depends}, adduser, procps
Recommends: openssl
Suggests: fail2ban, certbot
Section: net
Priority: optional
Homepage: https://www.uftpserver.com/
Description: lightweight FTP and FTPS server
 uFTP is an FTP server with explicit TLS, IPv4 and IPv6, hashed passwords,
 permissions and speed limits for each user, in one program and one
 configuration file. The service does not run as root. PAM is built in
 and off (ENABLE_PAM_AUTH).
CONTROL

(cd "$stage" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
dpkg-deb --build --root-owner-group "$stage" "$output/uftpserver_${package_version}_${arch}.deb" >/dev/null
echo "built $output/uftpserver_${package_version}_${arch}.deb"
