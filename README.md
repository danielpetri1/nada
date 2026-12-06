<h1 align="center">
  <img src="docs/assets/nada-header.svg" alt="∅ Nada" width="360" height="200">
</h1>

Nada is a MASQUE relay that securely tunnels TCP and UDP over HTTP/3.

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

## Run

For initial setup, copy the environment template from the repository root.

```sh
cp env-examples.sh env.sh
```

Edit `env.sh` for your deployment, setting:

- `RELAY_PORT` to the listen port and `RELAY_ADDRESS` to the full bind address, such as `[::1]:${RELAY_PORT}`.
- `RELAY_CONNECT_PORTS` to the allowed destination ports. Defaults are `53,80,443`. Set `RELAY_CONNECT_PORTS=""`
to allow every destination port.
- `RELAY_CERT` and `RELAY_KEY` to the paths of your certificate chain and private key.

Install `nada` with `bash build.sh`. Then load the settings into your shell and start the relay.

```bash
source ./env.sh
nada relay
```

See `nada relay --help` for options.

At the default `info` log level, Nada logs a heartbeat once a minute, even while
idle. It reports uptime and open QUIC connections, along with totals for QUIC
handshakes started, HTTP/3 connections established, and TCP and UDP tunnels
opened. Use `--log-level debug` for individual connection and tunnel events.
Logs use color on interactive terminals unless `NO_COLOR` is set to a nonempty value.

### Reliable vs. unreliable tunnels

The relay sends CONNECT-UDP replies in QUIC DATAGRAM frames when HTTP/3
Datagrams are negotiated and available. Otherwise, it sends reliable DATAGRAM
capsules over the request stream.

CONNECT always uses reliable HTTP/3 DATA.

### Hybrid post-quantum TLS key exchange

TLS 1.3 key agreement **requires** `X25519MLKEM768`, which combines X25519 with
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).

### Tunnel prioritization

The relay applies urgency and incrementality values from the request's HTTP `Priority` field.
Response streams are multiplexed by default. 

QUIC DATAGRAM frames are not affected by the prioritization mechanism.

## Experimental features

Cooperative MASQUE extensions are available [here](https://github.com/danielpetri1/quiche/tree/nada).