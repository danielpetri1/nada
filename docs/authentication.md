# Relay authentication

The relay checks access on each new CONNECT request.
It requires a bearer token by default and reads SHA-256 hashes from `secrets/tokens.txt`.

## Issue and use a token

Run `nada token` in the relay's working directory. It prints a random token
once and appends its SHA-256 hash to the file, creating it if needed.

Set `NADA_TOKEN` on the client or pass `--token` to `nada client`. Both accept
the raw token or a value prefixed with `Bearer `. Leave both unset for a
relay that needs no token. The CLI sends `Authorization`. The server also
accepts `Proxy-Authorization`. Send a single Bearer credential in one field.

To register an existing [bearer token](https://www.rfc-editor.org/rfc/rfc6750#section-2.1),
append its hex SHA-256 hash, computed over the exact case-sensitive token
without the scheme or a trailing newline. For example, with the token in
`NADA_TOKEN` and an existing token file, run

```bash
printf '%s' "$NADA_TOKEN" | shasum -a 256 | cut -d ' ' -f 1 >> secrets/tokens.txt
```

To identify a recipient, put a comment starting with `#` above the hash.
Delete the hash to revoke access. The relay re-reads the file every two seconds. Existing tunnels stay open.

## Other configurations

Use `RELAY_TOKENS` or `--tokens` to select another file. With an explicitly
empty path, `nada token` prints a token without saving its hash and
`nada relay` disables token authentication.

With `RELAY_CLIENT_CA` or `--client-ca` set, clients can also authenticate
with a certificate issued by that CA. To require a certificate, configure
the CA and set `RELAY_TOKENS=""`. Without either method, anyone who can reach
the relay can use its enabled tunnels.
