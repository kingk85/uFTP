#!/bin/sh
set -eu

ROOT=$(CDPATH="" cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"

key=${UFTP_APT_GPG_KEY:-}
output=${UFTP_APT_REPO_DIR:-dist/apt}
suite=${UFTP_APT_SUITE:-stable}
component=${UFTP_APT_COMPONENT:-main}
arch=${DEB_ARCH:-$(dpkg --print-architecture)}
pool="pool/${component}/u/uftpserver"
packages_dir="dists/${suite}/${component}/binary-${arch}"

if [ -z "$key" ]; then
    echo "build-repo: set UFTP_APT_GPG_KEY to the signing key fingerprint" >&2
    exit 2
fi
if [ "$#" -eq 0 ]; then
    set -- dist/*.deb
fi
if ! command -v apt-ftparchive >/dev/null 2>&1; then
    echo "build-repo: apt-ftparchive is required" >&2
    exit 1
fi
if ! command -v gpg >/dev/null 2>&1; then
    echo "build-repo: gpg is required" >&2
    exit 1
fi

mkdir -p "$output"
[ ! -e "$output/dists" ] || rm -rf -- "$output/dists" "$output/pool"
mkdir -p "$output/$pool" "$output/$packages_dir"

for deb in "$@"; do
    if [ ! -f "$deb" ]; then
        echo "build-repo: missing package $deb" >&2
        exit 1
    fi
    install -m 0644 "$deb" "$output/$pool/"
done

(
    cd "$output"
    apt-ftparchive packages "$pool" > "$packages_dir/Packages"
    gzip -9 -n -c "$packages_dir/Packages" > "$packages_dir/Packages.gz"
    release_tmp=$(mktemp)
    trap 'rm -f "$release_tmp"' EXIT HUP INT TERM
    apt-ftparchive \
        -o "APT::FTPArchive::Release::Origin=uFTP" \
        -o "APT::FTPArchive::Release::Label=uFTP" \
        -o "APT::FTPArchive::Release::Suite=$suite" \
        -o "APT::FTPArchive::Release::Codename=$suite" \
        -o "APT::FTPArchive::Release::Architectures=$arch" \
        -o "APT::FTPArchive::Release::Components=$component" \
        -o "APT::FTPArchive::Release::Description=uFTP package repository" \
        release "dists/$suite" > "$release_tmp"
    mv "$release_tmp" "dists/$suite/Release"
    trap - EXIT HUP INT TERM
)

gpg --batch --yes --local-user "$key" --digest-algo SHA256 \
    --clearsign -o "$output/dists/$suite/InRelease" \
    "$output/dists/$suite/Release"
gpg --batch --yes --local-user "$key" --digest-algo SHA256 \
    --armor --detach-sign -o "$output/dists/$suite/Release.gpg" \
    "$output/dists/$suite/Release"
gpg --batch --yes --export "$key" > "$output/uftpserver-archive-keyring.gpg"
chmod 0644 "$output/uftpserver-archive-keyring.gpg"

case "$output" in
    /*) repo_path=$output ;;
    *) repo_path=$ROOT/$output ;;
esac
echo "built signed APT repository in $output"
echo "client source: deb [signed-by=/usr/share/keyrings/uftpserver-archive-keyring.gpg] file:$repo_path $suite $component"
