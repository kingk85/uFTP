# Hook: users checked by a web API (example to adapt)

**Tried with a local test server in the uFTP suite, not with your API.** Change the request and the answer to what your API speaks.

The script POSTs `{"name": "...", "password": "..."}` as JSON to `url` and expects `{"ok": true, "home": "/srv/ftp/alice", ...}` (HTTP 200) or `{"ok": false}`. HTTP 401 or 403 is a refusal; no answer, a 5xx or something that is not JSON means **not available**.

- Use **HTTPS** (the certificate is checked: the password crosses the network). Put a token in the conf file (`0600`) if the API wants one; it goes in the `Authorization` header, never on a command line.
- The timeout is 3 seconds by default, and the uFTP hook limit (`AUTH_HOOK_TIMEOUT_SECONDS`) is 5: keep the first below the second.
- The API decides everything about the user: **a wrong `home` is a wrong folder for that user**. The server of uFTP checks that it exists and is absolute, nothing more.
