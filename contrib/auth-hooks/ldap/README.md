# Hook: users of an LDAP directory (example to adapt)

**Not tried against a real LDAP server in the uFTP suite**: the logic is tested with a stand-in `ldapwhoami`. Try it with your directory first.

The hook **binds** as the user (`ldapwhoami -x -D <dn> -y /dev/stdin`): the directory itself checks the password, no hash is stored anywhere. Install `ldap-utils` (Debian) or `openldap-clients`.

- The status of `ldapwhoami` tells the cases apart: **49 (invalid credentials) = refused**, any other failure (server down, timeout) = **not available** (exit 3, nobody gets in; the users of `uftpd.cfg` still log in).
- **An empty password** is an anonymous bind in LDAP and succeeds: the script refuses it before anything else. Keep that.
- The password goes on the **standard input** of `ldapwhoami` (`-y /dev/stdin`), not in the arguments. Use `ldaps://` or `ldap://` with StartTLS (add `-ZZ`): the password crosses the network.
- The home folder comes from a template (`home = /srv/ftp/%s`) and must exist. For a different folder or a group-based setting, read the attributes with `ldapsearch` after the bind.
