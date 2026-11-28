#!/bin/sh
set -eu

lineage=${1:-${RENEWED_LINEAGE:-}}
if [ -z "$lineage" ]; then
    echo "uftp-deploy-hook: set RENEWED_LINEAGE or pass the live directory" >&2
    exit 2
fi
if [ ! -f "$lineage/fullchain.pem" ] || [ ! -f "$lineage/privkey.pem" ]; then
    echo "uftp-deploy-hook: certificate files missing in $lineage" >&2
    exit 2
fi

destination=${UFTP_TLS_DIR:-/etc/uftp/tls}
group=${UFTP_GROUP:-uftp}
reload=${UFTP_RELOAD_CMD:-systemctl kill --kill-whom=main -s HUP uftp.service}

# certbot runs this hook for every certificate of the host. The one to use is chosen by
# running the hook once by hand with its live directory; the name is remembered here.
chosen_file="$destination/lineage"
name=$(basename "$lineage")
if [ -n "${1:-}" ]; then
    remember=1
else
    remember=0
    if [ -f "$chosen_file" ]; then
        if [ "$(cat "$chosen_file")" != "$name" ]; then
            echo "uftp-deploy-hook: $name is not the uFTP certificate, ignored"
            exit 0
        fi
    else
        count=0
        for candidate in "$(dirname "$lineage")"/*/fullchain.pem; do
            [ -f "$candidate" ] && count=$((count + 1))
        done
        if [ "$count" -gt 1 ]; then
            echo "uftp-deploy-hook: several certificates and none chosen for uFTP, ignored" >&2
            echo "uftp-deploy-hook: run $0 LIVE_DIRECTORY once to choose" >&2
            exit 0
        fi
    fi
fi

install -d -m 0750 "$destination"
chmod 0750 "$destination"
cp "$lineage/fullchain.pem" "$destination/fullchain.pem.tmp"
cp "$lineage/privkey.pem" "$destination/privkey.pem.tmp"
chmod 0644 "$destination/fullchain.pem.tmp"
chmod 0640 "$destination/privkey.pem.tmp"
if [ "$(id -u)" -eq 0 ]; then
    chown root:"$group" "$destination" "$destination/fullchain.pem.tmp" \
        "$destination/privkey.pem.tmp"
fi
mv "$destination/fullchain.pem.tmp" "$destination/fullchain.pem"
mv "$destination/privkey.pem.tmp" "$destination/privkey.pem"
if [ "$remember" = 1 ]; then
    printf '%s\n' "$name" >"$chosen_file"
fi
if ! sh -c "$reload" >/dev/null 2>&1; then
    echo "uftp-deploy-hook: warning: reload command failed" >&2
fi
echo "uftp-deploy-hook: installed certificate from $lineage into $destination"
