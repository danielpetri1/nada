<h1 align="center">
  <img src="docs/assets/nada-header.svg" alt="Nada. Your sovereign relay for post-quantum connectivity." width="360" height="240">
</h1>

Nada is a MASQUE relay that tunnels TCP and UDP over HTTP/3.

## Technology stack

[![DOI](https://zenodo.org/badge/doi/10.1145/3822163.3827938.svg)](https://doi.org/10.1145/3822163.3827938)
[![DOI](https://zenodo.org/badge/doi/10.1145/3822163.3827938.svg)](https://doi.org/10.2313/NET-2026-05-1_10)

Nada is based on:

- [CONNECT-UDP](https://datatracker.ietf.org/doc/rfc9298/) (RFC 9298)
- [CONNECT](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4) (RFC 9114)
- [HTTP/3 prioritization](https://datatracker.ietf.org/doc/rfc9218/) (RFC 9218)
- [HTTP/3 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) (RFC 9220)
- [HTTP Datagrams and the Capsule Protocol](https://datatracker.ietf.org/doc/rfc9297/) (RFC 9297)

Please cite [CITATION.cff](CITATION.cff) if you use Nada in your research.

Nada is **not** intended for production.

## Run

For initial setup, copy the environment template from the repository root.

```sh
cp env-examples.sh env.sh
```

Edit `env.sh` for your deployment, setting:

- `RELAY_PORT` to the listen port and `RELAY_ADDRESS` to the full bind address, for example `[::1]:${RELAY_PORT}`.
- `RELAY_CONNECT_PORTS` to the allowed destination ports. Defaults are `53,80,443`.
- `RELAY_CERT` and `RELAY_KEY` to the paths of your PEM certificate chain and private key.

Install `nada` with `bash build.sh`. Then load the settings into your shell and start the relay.

```sh
. ./env.sh
nada relay
```

The relay accepts IP addresses and DNS names for both CONNECT and CONNECT-UDP.
CONNECT-UDP uses the `/.well-known/masque/udp/{target_host}/{target_port}/` URI template.
See `nada relay --help` for options.

### UDP transmission

The relay sends UDP replies in QUIC DATAGRAM frames by default. This mode
requires the peer to negotiate HTTP/3 Datagrams. With `--reliable`, the relay
sends replies in DATAGRAM capsules over the request stream. It accepts both
encodings in either mode, subject to HTTP/3 Datagram negotiation. TCP CONNECT
always uses reliable HTTP/3 DATA.

### TLS and priority

TLS 1.3 key agreement requires `X25519MLKEM768`, which combines X25519 with
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).

The relay reads each CONNECT or CONNECT-UDP request's HTTP `Priority` field
and applies its urgency and incrementality to the response stream. The defaults
are urgency 3 and non-incremental delivery. For example, `Priority: u=2, i`
requests higher urgency and incremental delivery. QUIC DATAGRAM frames are
outside the stream scheduler.
