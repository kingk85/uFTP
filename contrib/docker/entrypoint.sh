#!/bin/sh
# Starts uFTP. A build with TLS needs a certificate to start. If there is none in /etc/uftp/tls, a self-signed one is made so the
# server can start; FTPS clients will not trust it. Put your own cert.pem and key.pem in that folder (mount it) for real use.
set -e
dir=/etc/uftp/tls
if [ ! -f "$dir/cert.pem" ] || [ ! -f "$dir/key.pem" ]; then
    if ! ( : > "$dir/.write-test" ) 2>/dev/null; then
        echo "uFTP image: there is no cert.pem and key.pem in $dir and the folder is not writable: mount a folder with your certificate and key there" >&2
        exit 1
    fi
    rm -f "$dir/.write-test"
    echo "uFTP image: no certificate in $dir: making a self-signed one (replace it with your own cert.pem and key.pem)" >&2
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=uftp" \
        -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
    chmod 600 "$dir/key.pem"
fi
exec /usr/local/sbin/uFTP "$@"
