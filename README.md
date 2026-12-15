<h1 align="center">
  <img src="docs/assets/nada-header.svg" alt="∅ Nada" width="360" height="200">
</h1>

Nada is a sovereign relay for resilient post-quantum connectivity.

## Technology stack

[![DOI 10.1145/3822163.3827938](docs/assets/doi-3822163.3827938.svg)](https://doi.org/10.1145/3822163.3827938)
[![DOI 10.1145/3822163.3827940](docs/assets/doi-3822163.3827940.svg)](https://dl.acm.org/doi/10.1145/3822163.3827940)
[![DOI 10.2313/NET-2026-05-1_10](docs/assets/doi-NET-2026-05-1_10.svg)](https://doi.org/10.2313/NET-2026-05-1_10)

Nada tunnels UDP, TCP, IP, and Ethernet over HTTP/3 using:

- [CONNECT-UDP](https://datatracker.ietf.org/doc/rfc9298/) (RFC 9298)
- [CONNECT](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4) (RFC 9114)
- [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) (RFC 9484)
- [CONNECT-Ethernet](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-ethernet/) (IETF draft)
- [HTTP/3 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) (RFC 9220)
- [HTTP Datagrams and the Capsule Protocol](https://datatracker.ietf.org/doc/rfc9297/) (RFC 9297)
- [HTTP/3 stream prioritization](https://datatracker.ietf.org/doc/rfc9218/) (RFC 9218)
- [Multipath QUIC](https://www.rfc-editor.org/info/rfc10069/) (RFC 10069)

Please cite [CITATION.cff](CITATION.cff) if you use Nada in your research.

## Features

Nada is compatible with Apple's [NERelay API](https://developer.apple.com/documentation/networkextension/nerelaymanager).

- **Post-quantum encryption:** TLS 1.3 with hybrid `X25519MLKEM768` or `SecP256r1MLKEM768` key agreement.
- **Multipath resilience:** redundant QUIC paths keep traffic flowing if the primary path fails.
- **Reliable transmission:** datagram tunnels use QUIC DATAGRAM frames when available. `--substrate reliable` uses capsules with QUIC loss recovery. TCP always uses HTTP/3 DATA frames.
- **Tunnel prioritization:** the request's HTTP `Priority` field controls response stream scheduling.

## Deploy and run

Install Nada and copy the environment template:

```sh
bash build.sh
cp env-examples.sh env.sh
```

Set `RELAY_CERT`, `RELAY_KEY`, and `RELAY_ADDRESS` in `env.sh`. The template
listens on `[::1]:443` and enables UDP and TCP on destination ports `53,80,443`.
Use `all` to allow every nonzero destination port, or unset a protocol's variable
to disable it. Enable at least one tunnel.

Generate an access code, load the settings, and start the relay:

```bash
mkdir -p secrets
nada token --tokens secrets/tokens.txt
source ./env.sh
nada relay
```

The relay reads `secrets/tokens.txt` by default. An explicitly empty
`RELAY_TOKENS` disables token authentication. With `RELAY_CLIENT_CA` set,
a valid client certificate also grants access. See [access codes](docs/access-codes.md).

Connect a local UDP socket to a destination through the relay:

```sh
nada client --relay relay.example \
    --token 'your eight-word access code' --connect-udp '[2001:db8::53]:53'
```

The client listens on `[::1]:18018`. Use `--connect-tcp` for TCP, or
`--udp-listen` and `--tcp-listen` to change the local address.

For IP and Ethernet tunnels on Linux, see [remote access](docs/linux-tunnels.md)
and [site-to-site VPNs](docs/site-to-site.md). Use `nada relay --help` and
`nada client --help` for all options.

### Experimental features

Cooperative MASQUE extensions are available [here](https://github.com/danielpetri1/quiche/tree/nada).
