#!/bin/sh
# Builds the signed APT and RPM repositories in dist/repositories/ from the packages in dist/<version>/.
# The folder is ready for the upload: its content goes in public_html/ (apt/ and rpm/ at the root of the site).
#
#   packaging/build-repositories.sh [--no-apt] [--no-rpm]
#
# The signing key: GNUPGHOME (default: ~/.config/uftp-package-signing) with one secret key; UFTP_GPG_KEY chooses it by fingerprint.
# The private key stays there, never in dist/repositories. The RPM are signed in a Rocky Linux container (Docker).
set -eu

root=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

do_apt=1
do_rpm=1
for option in "$@"; do
    case "$option" in
        --no-apt) do_apt=0 ;;
        --no-rpm) do_rpm=0 ;;
        *) echo "usage: $0 [--no-apt] [--no-rpm]" >&2; exit 2 ;;
    esac
done

version=$(sed -n 's/^#define UFTP_SERVER_VERSION *"v\([0-9.]*\).*/\1/p' ftpServer.h)
[ -n "$version" ] || { echo "no version in ftpServer.h" >&2; exit 1; }
src=${PACKAGES_DIR:-dist/$version}
out=${REPO_DIR:-dist/repo}
repo_url=${REPO_URL:-https://www.uftpserver.com/repo}
export GNUPGHOME=${GNUPGHOME:-$HOME/.config/uftp-package-signing}
key=${UFTP_GPG_KEY:-$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')}
[ -n "$key" ] || { echo "no signing key in $GNUPGHOME (see the header of this script)" >&2; exit 1; }
fingerprint=$(gpg --with-colons --fingerprint "$key" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
for tool in gpg dpkg-scanpackages apt-ftparchive; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed" >&2; exit 1; }
done
[ -d "$src" ] || { echo "no packages in $src" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/apt" "$out/rpm"
gpg --batch --yes --export "$key" > "$out/apt/uftpserver-archive-keyring.gpg"
gpg --batch --yes --armor --export "$key" > "$out/rpm/RPM-GPG-KEY-uftp"

if [ "$do_apt" = 1 ]; then
    add_deb()
    {
        suite=$1; arch=$2; deb=$3
        pool="$out/apt/pool/$suite/main/u/uftpserver"
        mkdir -p "$pool"
        cp -f "$deb" "$pool/"
    }
    for deb in "$src"/*.deb; do
        [ -f "$deb" ] || continue
        case "$(basename "$deb")" in
            *~debian12_amd64.deb) add_deb bookworm amd64 "$deb" ;;
            *~debian12_arm64.deb) add_deb bookworm arm64 "$deb" ;;
            *~debian12_armhf.deb) add_deb bookworm armhf "$deb" ;;
            *~debian13_amd64.deb) add_deb trixie amd64 "$deb" ;;
            *~debian13_arm64.deb) add_deb trixie arm64 "$deb" ;;
            *~ubuntu22.04_amd64.deb) add_deb jammy amd64 "$deb" ;;
            *~ubuntu24.04_amd64.deb) add_deb noble amd64 "$deb" ;;
        esac
    done

    for suite_dir in "$out"/apt/pool/*; do
        [ -d "$suite_dir" ] || continue
        suite=$(basename "$suite_dir")
        arches=""
        for arch in amd64 arm64 armhf; do
            if ls "$suite_dir"/main/u/uftpserver/*_"$arch".deb >/dev/null 2>&1; then
                mkdir -p "$out/apt/dists/$suite/main/binary-$arch"
                ( cd "$out/apt" && dpkg-scanpackages -a "$arch" "pool/$suite" > "dists/$suite/main/binary-$arch/Packages" )
                ( cd "$out/apt/dists/$suite/main/binary-$arch" && gzip -9 -n -c Packages > Packages.gz )
                arches="$arches $arch"
            fi
        done
        [ -n "$arches" ] || continue
        ( cd "$out/apt" && apt-ftparchive \
            -o "APT::FTPArchive::Release::Origin=uFTP" \
            -o "APT::FTPArchive::Release::Label=uFTP" \
            -o "APT::FTPArchive::Release::Suite=$suite" \
            -o "APT::FTPArchive::Release::Codename=$suite" \
            -o "APT::FTPArchive::Release::Architectures=${arches# }" \
            -o "APT::FTPArchive::Release::Components=main" \
            release "dists/$suite" > "dists/$suite/Release" )
        gpg --batch --yes --local-user "$key" --digest-algo SHA256 --clearsign -o "$out/apt/dists/$suite/InRelease" "$out/apt/dists/$suite/Release"
        gpg --batch --yes --local-user "$key" --digest-algo SHA256 --armor --detach-sign -o "$out/apt/dists/$suite/Release.gpg" "$out/apt/dists/$suite/Release"
    done

    cat > "$out/apt/README.txt" <<APT
APT repository (Debian 12 bookworm, Debian 13 trixie, Ubuntu 22.04 jammy, Ubuntu 24.04 noble):

  sudo curl -fsSL $repo_url/apt/uftpserver-archive-keyring.gpg -o /usr/share/keyrings/uftpserver-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/uftpserver-archive-keyring.gpg] $repo_url/apt bookworm main" | sudo tee /etc/apt/sources.list.d/uftp.list
  sudo apt update && sudo apt install uftpserver

Replace bookworm with trixie, jammy or noble for the other systems. The architecture (amd64, arm64,
armhf) is the one of the system. The key fingerprint is $fingerprint:
  gpg --show-keys /usr/share/keyrings/uftpserver-archive-keyring.gpg
APT
fi

if [ "$do_rpm" = 1 ]; then
    add_rpm()
    {
        repo=$1; arch=$2; rpmfile=$3
        directory="$out/rpm/$repo/$arch"
        mkdir -p "$directory"
        cp -f "$rpmfile" "$directory/"
    }
    for rpmfile in "$src"/rpm/*.rpm; do
        [ -f "$rpmfile" ] || continue
        case "$(basename "$rpmfile")" in
            *.el9.x86_64.rpm) add_rpm el9 x86_64 "$rpmfile" ;;
            *.el9.aarch64.rpm) add_rpm el9 aarch64 "$rpmfile" ;;
            *.el10.x86_64.rpm) add_rpm el10 x86_64 "$rpmfile" ;;
            *.el10.aarch64.rpm) add_rpm el10 aarch64 "$rpmfile" ;;
        esac
    done

    command -v docker >/dev/null 2>&1 || { echo "docker is needed to sign the RPM" >&2; exit 1; }
    gnupg_copy=$(mktemp -d)
    rm -rf "$gnupg_copy"
    cp -a "$GNUPGHOME" "$gnupg_copy"
    trap 'rm -rf "$gnupg_copy"' EXIT HUP INT TERM
    docker run --rm -e KEY="$key" -e OWNER="$(id -u):$(id -g)" -v "$root/$out/rpm:/repo" -v "$gnupg_copy:/root/.gnupg" rockylinux:9 sh -ec '
        export GNUPGHOME=/root/.gnupg
        dnf install -y rpm-sign createrepo_c gnupg2 >/dev/null 2>&1
        for directory in /repo/el*/*; do
            [ -d "$directory" ] || continue
            if ls "$directory"/*.rpm >/dev/null 2>&1; then
                ( cd "$directory" && rpmsign --addsign --define "_gpg_name $KEY" *.rpm >/dev/null && createrepo_c --quiet . )
            fi
        done
        chown -R "$OWNER" /repo'
    rm -rf "$gnupg_copy"
    trap - EXIT HUP INT TERM

    cat > "$out/rpm/uftp.repo" <<REPO
[uftp]
name=uFTP
baseurl=$repo_url/rpm/el\$releasever/\$basearch/
enabled=1
gpgcheck=1
gpgkey=$repo_url/rpm/RPM-GPG-KEY-uftp
REPO
    cat > "$out/rpm/README.txt" <<RPM
RPM repository (Rocky Linux and EL 9 and 10, x86_64 and aarch64):

  rpm --import $repo_url/rpm/RPM-GPG-KEY-uftp
  curl -fsSL $repo_url/rpm/uftp.repo -o /etc/yum.repos.d/uftp.repo
  dnf install uftpserver

The repository takes the release and the architecture from the system (el9/el10, x86_64/aarch64). The key fingerprint
is $fingerprint; check a downloaded package with: rpm -K uftpserver-*.rpm
RPM
fi

echo "==> repositories ready in $out/"
echo "    upload the folder $out/ in public_html/ (it becomes public_html/repo/apt and public_html/repo/rpm)"
