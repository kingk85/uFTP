%global debug_package %{nil}
%{!?pkgversion:%global pkgversion 4.4.0}
%{!?_unitdir:%global _unitdir /usr/lib/systemd/system}

Name:           uftpserver
Version:        %{pkgversion}
Release:        1%{?dist}
Summary:        Lightweight FTP and FTPS server

License:        MIT
URL:            https://www.uftpserver.com/
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  openssl-devel
BuildRequires:  pam-devel
BuildRequires:  systemd-rpm-macros
Requires:       openssl
Requires(pre):   shadow-utils
Requires(post):  systemd
Requires(preun): systemd
Requires(postun): systemd

%description
uFTP is an FTP server with explicit TLS, IPv4 and IPv6, hashed passwords,
permissions and speed limits for each user, in one program and one
configuration file. The service does not run as root. PAM is built in
and off (ENABLE_PAM_AUTH).

%prep
%setup -q

%build
make CFLAGSTEMP="-c -Wall -I. -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE" \
     ENABLE_OPENSSL_SUPPORT="-D OPENSSL_ENABLED" \
     ENABLE_PAM_SUPPORT="-D PAM_SUPPORT_ENABLED" PAM_AUTH_LIB="-lpam" \
     LIBS="-lpthread -lssl -lcrypto -pie -Wl,-z,relro,-z,now"

%install
rm -rf %{buildroot}
install -D -m 0755 build/uFTP %{buildroot}%{_sbindir}/uFTP
install -D -m 0755 build/uftpctl %{buildroot}%{_sbindir}/uftpctl
install -D -m 0640 packaging/debian/uftpd.cfg %{buildroot}%{_sysconfdir}/uftp/uftpd.cfg
install -D -m 0644 contrib/systemd/uftp.service %{buildroot}%{_unitdir}/uftpserver.service
sed -i 's|/usr/local/sbin/uFTP|/usr/sbin/uFTP|; s|journalctl -u uftp|journalctl -u uftpserver|; s|systemctl restart uftp|systemctl restart uftpserver|' %{buildroot}%{_unitdir}/uftpserver.service
install -D -m 0644 contrib/pam/uftp %{buildroot}%{_sysconfdir}/pam.d/uftpserver
install -D -m 0644 README.md %{buildroot}%{_docdir}/%{name}/README.md
install -D -m 0644 SECURITY.md %{buildroot}%{_docdir}/%{name}/SECURITY.md
install -D -m 0644 packaging/debian/copyright %{buildroot}%{_docdir}/%{name}/copyright
install -D -m 0644 packaging/debian/uftpd.cfg %{buildroot}%{_docdir}/%{name}/examples/uftpd.cfg
install -D -m 0644 contrib/systemd/pam-system-users.conf %{buildroot}%{_docdir}/%{name}/examples/systemd/pam-system-users.conf
install -D -m 0644 contrib/fail2ban/uftp.conf %{buildroot}%{_docdir}/%{name}/examples/fail2ban/uftp.conf
install -D -m 0644 contrib/fail2ban/uftp.jail.conf %{buildroot}%{_docdir}/%{name}/examples/fail2ban/uftp.jail.conf
install -D -m 0755 contrib/certbot/uftp-deploy-hook.sh %{buildroot}%{_docdir}/%{name}/examples/certbot/uftp-deploy-hook.sh
install -D -m 0644 contrib/certbot/README.md %{buildroot}%{_docdir}/%{name}/examples/certbot/README.md
for directory in auth-hooks site-commands; do
    if [ -d "contrib/$directory" ]; then
        (cd "contrib/$directory" && find . -type f ! -path '*__pycache__*' -print0) | while IFS= read -r -d '' file; do
            mode=0644; [ ! -x "contrib/$directory/$file" ] || mode=0755
            install -D -m "$mode" "contrib/$directory/$file" "%{buildroot}%{_docdir}/%{name}/examples/$directory/$file"
        done
    fi
done
install -d %{buildroot}%{_mandir}/man8 %{buildroot}%{_mandir}/man5
gzip -9 -n -c man/uFTP.8 > %{buildroot}%{_mandir}/man8/uFTP.8.gz
gzip -9 -n -c man/uftpctl.8 > %{buildroot}%{_mandir}/man8/uftpctl.8.gz
gzip -9 -n -c man/uftpd.cfg.5 > %{buildroot}%{_mandir}/man5/uftpd.cfg.5.gz
chmod 0644 %{buildroot}%{_mandir}/man8/*.gz %{buildroot}%{_mandir}/man5/*.gz

%pre
getent group uftp >/dev/null 2>&1 || groupadd -r uftp
getent passwd uftp >/dev/null 2>&1 || useradd -r -g uftp -d /srv/ftp -s /sbin/nologin -M uftp
exit 0

%post
[ -d /srv/ftp ] || install -d -m 0755 -o uftp -g uftp /srv/ftp
[ -d /etc/uftp/tls ] || install -d -m 0750 -o root -g uftp /etc/uftp/tls
if [ ! -e /etc/uftp/tls/cert.pem ] && [ ! -e /etc/uftp/tls/key.pem ] && command -v openssl >/dev/null 2>&1; then
    (umask 027; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$(hostname)" \
        -keyout /etc/uftp/tls/key.pem -out /etc/uftp/tls/cert.pem >/dev/null 2>&1) || true
    chown root:uftp /etc/uftp/tls/*.pem 2>/dev/null || true
    chmod 0640 /etc/uftp/tls/*.pem 2>/dev/null || true
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    [ "${1:-0}" -le 1 ] || systemctl try-restart uftpserver.service >/dev/null 2>&1 || true
fi
exit 0

%preun
if [ "${1:-0}" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop uftpserver.service >/dev/null 2>&1 || true
    systemctl disable uftpserver.service >/dev/null 2>&1 || true
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0

%files
%{_docdir}/%{name}/README.md
%{_docdir}/%{name}/SECURITY.md
%{_docdir}/%{name}/copyright
%{_docdir}/%{name}/examples
%dir %attr(0750,root,uftp) %{_sysconfdir}/uftp
%config(noreplace) %attr(0640,root,uftp) %{_sysconfdir}/uftp/uftpd.cfg
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/pam.d/uftpserver
%attr(0755,root,root) %{_sbindir}/uFTP
%attr(0755,root,root) %{_sbindir}/uftpctl
%{_unitdir}/uftpserver.service
%{_mandir}/man8/uFTP.8.gz
%{_mandir}/man8/uftpctl.8.gz
%{_mandir}/man5/uftpd.cfg.5.gz

%changelog
