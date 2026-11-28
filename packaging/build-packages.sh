#!/bin/sh
# Builds all the packages on this machine and leaves them ready to upload by FTP:
#   dist/<version>/          the .deb (Debian, Ubuntu, arm64, armhf) and index.html
#   dist/<version>/rpm/      the RPM (Rocky/EL 9 and 10, x86_64 and aarch64)
#   dist/<version>/SHA256SUMS
#
#   packaging/build-packages.sh [--no-deb] [--no-rpm] [--no-arm] [--collect-only]
#
# The build and the trials run in clean containers (Docker); ARM uses the emulation of Docker (QEMU). It takes a while.
# --collect-only: no build, only the collection of the packages that are already in dist/.
set -eu

root=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

do_deb=1
do_rpm=1
do_arm=1
collect_only=0

for option in "$@"; do
    case "$option" in
        --no-deb) do_deb=0 ;;
        --no-rpm) do_rpm=0 ;;
        --no-arm) do_arm=0 ;;
        --collect-only) collect_only=1 ;;
        *) echo "usage: $0 [--no-deb] [--no-rpm] [--no-arm] [--collect-only]" >&2; exit 2 ;;
    esac
done
[ "$do_deb" = 1 ] || [ "$do_rpm" = 1 ] || { echo "nothing to do: --no-deb and --no-rpm together" >&2; exit 2; }

version=$(sed -n 's/^#define UFTP_SERVER_VERSION *"v\([0-9.]*\).*/\1/p' ftpServer.h)
[ -n "$version" ] || { echo "no version in ftpServer.h" >&2; exit 1; }
out="dist/$version"

command -v docker >/dev/null 2>&1 || { echo "docker is needed" >&2; exit 1; }

ensure_arm()
{
    [ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] && [ -e /proc/sys/fs/binfmt_misc/qemu-arm ] && return 0
    echo "==> enabling the emulation of ARM (QEMU)"
    docker run --privileged --rm tonistiigi/binfmt --install arm64,arm >/dev/null
}

if [ "$collect_only" = 0 ]; then
    if [ "$do_deb" = 1 ]; then
        echo "==> .deb amd64 (Debian 12/13, Ubuntu 22.04/24.04)"
        ./contrib/release/build-distros.sh
        if [ "$do_arm" = 1 ]; then
            ensure_arm
            echo "==> .deb arm64 (Debian 12/13) and armhf (Debian 12, ARMv7)"
            ARCH=arm64 DOCKER_OPTIONS="--platform linux/arm64" ./contrib/release/build-distros.sh debian:12 debian:13
            ARCH=armhf DOCKER_OPTIONS="--platform linux/arm/v7" ./contrib/release/build-distros.sh debian:12
        fi
    fi
    if [ "$do_rpm" = 1 ]; then
        echo "==> RPM x86_64 (Rocky Linux/EL 9 and 10)"
        ./packaging/rpm/build-rpm.sh rockylinux:9 rockylinux:10
        if [ "$do_arm" = 1 ]; then
            ensure_arm
            echo "==> RPM aarch64 (Rocky Linux/EL 9 and 10)"
            ARCH=aarch64 DOCKER_OPTIONS="--platform linux/arm64" ./packaging/rpm/build-rpm.sh rockylinux:9 rockylinux:10
        fi
    fi
fi

echo "==> collecting in $out"
mkdir -p "$out/rpm"
for directory in dist/debian12 dist/debian13 dist/ubuntu22.04 dist/ubuntu24.04 dist/debian12-arm64 dist/debian13-arm64 dist/debian12-armhf; do
    [ -d "$directory" ] && cp -f "$directory"/*.deb "$out/" 2>/dev/null || true
done
for directory in dist/rpm/rockylinux9-x86_64 dist/rpm/rockylinux9-aarch64 dist/rpm/rockylinux10-x86_64 dist/rpm/rockylinux10-aarch64; do
    [ -d "$directory" ] && cp -f "$directory"/*.rpm "$out/rpm/" 2>/dev/null || true
done
rm -rf dist/debian12 dist/debian13 dist/ubuntu22.04 dist/ubuntu24.04 dist/debian12-arm64 dist/debian13-arm64 dist/debian12-armhf dist/rpm

[ -n "$(ls "$out"/*.deb 2>/dev/null)" ] || { echo "no .deb in $out" >&2; exit 1; }
( cd "$out" && sha256sum *.deb $( [ -n "$(ls rpm/*.rpm 2>/dev/null)" ] && echo rpm/*.rpm ) > SHA256SUMS )
if [ -n "$(ls "$out"/rpm/*.rpm 2>/dev/null)" ]; then
    ( cd "$out/rpm" && sha256sum *.rpm > SHA256SUMS )
fi

{
    printf '<!doctype html><meta charset="utf-8"><title>uFTP %s packages</title>\n' "$version"
    printf '<h1>uFTP %s packages</h1>\n<p><a href="SHA256SUMS">SHA256SUMS</a></p>\n<ul>\n' "$version"
    for file in "$out"/*.deb; do name=$(basename "$file"); printf '<li><a href="%s">%s</a></li>\n' "$name" "$name"; done
    printf '</ul>\n'
    if [ -n "$(ls "$out"/rpm/*.rpm 2>/dev/null)" ]; then
        printf '<h2>RPM</h2>\n<ul>\n'
        for file in "$out"/rpm/*.rpm; do name=$(basename "$file"); printf '<li><a href="rpm/%s">rpm/%s</a></li>\n' "$name" "$name"; done
        printf '</ul>\n'
    fi
} > "$out/index.html"

echo "==> ready: $out/"
echo "    upload by FTP: $out/  ->  public_html/downloads/packages/$version/"
