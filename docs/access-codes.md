# Relay access codes

Run `nada token` in the relay's working directory to generate an eight-word
access code. Nada prints the code and appends its hash to `secrets/tokens.txt`,
creating the directory and file if needed.

On the client, set `NADA_TOKEN` to the eight words or pass them in quotes to
`nada client --token`.

To identify the recipient, add a comment starting with `#` on the line above
the hash. To revoke access, delete the hash. The relay rereads the file every
two seconds and checks each new CONNECT request. Existing tunnels stay open.

## Relay configuration

Use `RELAY_TOKENS` or `--tokens` to specify another file. Given an empty
path, `nada token` prints the code without saving its hash and `nada relay`
disables access codes.

With `RELAY_CLIENT_CA` or `--client-ca` set, clients can also authenticate
with a certificate issued by that CA. To require a certificate, configure
the CA and set `RELAY_TOKENS=""`. Without either method, anyone can use the relay.
