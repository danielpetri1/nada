# Relay access codes

Issue a separate code for each user or device. From the relay's working directory,
with its usual TLS and tunnel settings already configured, run these commands.

```sh
mkdir -p secrets
nada token --tokens secrets/tokens.txt
nada relay --tokens secrets/tokens.txt
```

The first invocation of `nada token --tokens FILE` creates the file. Each call
appends a SHA-256 hash and prints the eight words to stdout and the hash to
stderr. Send only the words privately to the user. Record which hash belongs
to whom so you can revoke individual codes. A bare `nada token` prints both
without registering the code.

Set `RELAY_TOKENS` instead of passing `--tokens` to the relay if preferred.
Without either, token checks are disabled. The relay can require both a token
and a client certificate by setting `--client-ca` too.

## Connect

On macOS, save the words in the access code panel. To replace a code, choose
**⋯ → Access code…**. Removing the configuration clears the saved credential.

For `nada client`, add `--token "$code"` with the eight words in `code` to your usual command,
or set `NADA_TOKEN`. To keep the words out of the shell history and process
arguments, read them in Bash before running the client.

```bash
read -r -s -p 'Nada access code: ' NADA_TOKEN
echo
export NADA_TOKEN
# Run your usual nada client command here.
unset NADA_TOKEN
```

Both clients ignore case and extra whitespace. Each word encodes an 11-bit
index in the [BIP-39 English word list](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
The eight independent indices form 88 random bits. The client sends them as
22 lowercase hex digits in an HTTP `Authorization: Bearer` header over TLS.
The file contains the SHA-256 hash of those 22 ASCII characters, in hex.
The words and the bearer grant the same access. Never enter a wallet recovery phrase.

## Revoke access

Delete the user's hash line. The relay rereads the file every two seconds.
It accepts blank lines and lines beginning with `#`. Missing or malformed files
prevent startup. If the file becomes unreadable or malformed while running,
the relay rejects new tunnels until the file is restored. An empty file denies
all new tunnels.

The relay checks every CONNECT request, including requests on existing QUIC
connections. A missing or incorrect code returns HTTP 401 before forwarding.
Already-open tunnels continue until closed. Restarting the relay closes all
tunnels if immediate disconnection is necessary.
