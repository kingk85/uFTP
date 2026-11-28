# uFTP image that does not run as root.
# Build from the root of the repository:   docker build -f contrib/docker/Dockerfile -t uftp .
# See contrib/docker/README.md for the configuration and run commands.
FROM alpine:3.20 AS build
RUN apk add --no-cache build-base openssl-dev linux-headers
WORKDIR /src
COPY . .
# The Makefile is not changed: the options are given on the command line (TLS with OpenSSL; IPv6 is on by default).
RUN mkdir -p build/modules && make ENABLE_OPENSSL_SUPPORT='-D OPENSSL_ENABLED' 'LIBS=-lpthread -lssl -lcrypto'

FROM alpine:3.20
RUN apk add --no-cache libssl3 openssl tini \
 && addgroup -S -g 10001 uftp \
 && adduser -S -u 10001 -G uftp -h /srv/ftp -s /sbin/nologin uftp \
 && mkdir -p /srv/ftp /var/log/uftp /etc/uftp/tls \
 && chown uftp:uftp /srv/ftp /var/log/uftp /etc/uftp/tls
COPY --from=build /src/build/uFTP /usr/local/sbin/uFTP
COPY contrib/docker/uftpd.cfg /etc/uftp/uftpd.cfg
COPY contrib/docker/entrypoint.sh /usr/local/bin/uftp-entrypoint.sh
# uFTP reads ./uftpd.cfg first: the working folder is the one of the configuration.
WORKDIR /etc/uftp
USER uftp
EXPOSE 2121 40000-40100
VOLUME ["/srv/ftp"]
# "unhealthy" if the control loop does not answer (HEALTH_PORT = 8080 in the uftpd.cfg of the image: keep it in yours, or remove this)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD wget -q -O /dev/null http://127.0.0.1:8080/livez || exit 1
# tini is process 1: as process 1 uFTP would ignore SIGTERM (the kernel gives process 1 no default action) and "docker stop" would have to kill it.
# The entrypoint makes a self-signed certificate if /etc/uftp/tls has none, then starts uFTP.
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/uftp-entrypoint.sh"]
