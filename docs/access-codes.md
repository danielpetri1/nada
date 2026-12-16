# Relay access codes

Access codes prevent the relay from establishing unauthorized tunnels.

From Nada's working directory, run:

```sh
mkdir -p secrets

# Generate an access code (consisting of 8 words) and store its hash
nada token --tokens secrets/tokens.txt
```

Then start the relay.

Nada reads `secrets/tokens.txt` by default. Use `RELAY_TOKENS` to choose another file.

`nada client --token` or `NADA_TOKEN` sets the client's access code.

Token authentication can be disabled by setting `RELAY_TOKENS` or `--tokens` to an empty string.
A client certificate, set with with `RELAY_CLIENT_CA` or `--client-ca`,
is required in that case.

With neither method configured, clients can connect without authentication.

The relay checks every CONNECT request. Without a valid client certificate,
a missing or incorrect code returns HTTP 401 when token authentication is enabled.
To revoke a code, delete its hash line. The relay rereads the file every two seconds.
Already-open tunnels continue until closed.
