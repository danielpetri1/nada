# Relay access codes

Access codes prevent the relay from establishing unauthorized tunnels.

From Nada's working directory, run:

```sh
mkdir -p secrets

# Generate an access code and store its hash
nada token --tokens secrets/tokens.txt
```

Then start the relay. It reads `secrets/tokens.txt` by default. Use `--tokens`
or `RELAY_TOKENS` to choose another file. Missing or malformed files prevent startup.

Give the eight words printed to stdout to the user. On the client, pass them
with `--token 'eight words here'` or set `NADA_TOKEN`. The file stores only hashes;
the hash is also printed to stderr when issuing a code.

Set `RELAY_TOKENS=""` or pass `--tokens ""` to disable token authentication.
With `RELAY_CLIENT_CA` or `--client-ca` set, either a valid client certificate
or a valid token grants access. With tokens disabled, a client certificate is
required. With neither method configured, clients can connect without authentication.

The relay checks every CONNECT request. Without a valid client certificate,
a missing or incorrect code returns HTTP 401 when token authentication is enabled.
To revoke a code, delete its hash line. The relay rereads the file every two
seconds. An unreadable or malformed file denies token access until restored;
an empty file denies all token access. Already-open tunnels continue until closed.
