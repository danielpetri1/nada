<h1 align="center">
  <img src="docs/assets/nada-header.svg" alt="Nada. Your sovereign relay for post-quantum connectivity." width="360" height="240">
</h1>

Nada is a MASQUE relay you can run yourself. It tunnels TCP and UDP over HTTP/3.

## Technology stack

[![DOI](https://zenodo.org/badge/doi/10.1145/3822163.3827938.svg)](https://doi.org/10.1145/3822163.3827938)
[![DOI](https://zenodo.org/badge/doi/10.1145/3822163.3827938.svg)](https://doi.org/10.2313/NET-2026-05-1_10)

Nada is compatible with Apple's [NERelay API](https://developer.apple.com/documentation/networkextension/nerelaymanager).
The implementation is based on:

- [CONNECT-UDP](https://datatracker.ietf.org/doc/rfc9298/) (RFC 9298)
- [CONNECT](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4) (RFC 9114)
- [HTTP/3 prioritization](https://datatracker.ietf.org/doc/rfc9218/) (RFC 9218)
- [HTTP/3 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) (RFC 9220)
- [HTTP Datagrams and the Capsule Protocol](https://datatracker.ietf.org/doc/rfc9297/) (RFC 9297)

As a prototype under construction, Nada is **not** intended for production.
Please cite [CITATION.cff](CITATION.cff) if you use Nada in your research.

## Setup

```sh
cp env-examples.sh env.sh

# Edit env.sh to match your deployment
vim env.sh

# Keep runtime settings in the current shell
source ./env.sh

# Install nada
bash build.sh
```

## Run

Applications can connect to Nada's local TCP or UDP listeners at `[::1]:18018` or `127.0.0.1:18018`.
Using the CLI for local testing requires specifying a `--target` to which all flows are sent.
The relay accepts IP addresses and resolves DNS hostnames for both CONNECT and CONNECT-UDP destinations.

```sh
# See available options
nada --help

# Start the relay
nada relay

# Open a CONNECT-UDP tunnel:
nada connect-udp --target 1.1.1.1:53

# Open a CONNECT tunnel:
nada connect --target 1.1.1.1:53

# Tunnel a DNS query through the relay:
dig @127.0.0.1 -p 18018 example.com +notcp +ignore
dig @::1 -p 18018 example.com +notcp +ignore
```

### Library

Nada's Rust library can also be used to open tunnels directly with `connect_udp` or `connect_tcp`.

The [HTTP/3 GET example](examples/get/main.rs) opens a single client-relay connection and opens concurrent tunnels with
potentially varying origins, paths, and priorities. Each tunnel carries an independent end-to-end HTTP/3 connection.

Run it from the repository root:

```sh
cargo run --release --example get
```

Scenarios can be specified in [scenarios.txt](examples/get/scenarios.txt), c.f. the [example guide](examples/get/README.md).

### Sending modes

Nada uses unreliable transmission by default.
Each endpoint selects its preferred substrate for all CONNECT-UDP tunnels. Both endpoints decode
both incoming formats regardless of their outgoing mode.

| Client       | Relay        | Client → relay    | Relay → client    |
|--------------|--------------|-------------------|-------------------|
| default      | default      | QUIC DATAGRAM     | QUIC DATAGRAM     |
| default      | `--reliable` | QUIC DATAGRAM     | DATAGRAM capsules |
| `--reliable` | default      | DATAGRAM capsules | QUIC DATAGRAM     |
| `--reliable` | `--reliable` | DATAGRAM capsules | DATAGRAM capsules |

Reliability covers the client–relay segment. CONNECT always carries
HTTP/3 DATA frames reliably and is therefore not affected by `--reliable`.

### Post-Quantum Safe Encryption

Nada requires `X25519MLKEM768` by default for TLS 1.3 key agreement between the client and relay.
This hybrid group combines X25519 with post-quantum [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).

Set `TLS_CURVES_LIST` in `env.sh` to override allowed groups.

### Tunnel prioritization

Library callers can use `connect_udp_with_priority(target, urgency, incremental)`
to choose each tunnel's priority.

CONNECT and CONNECT-UDP requests use HTTP Priority `u=3,i` by default.

## Experimental features

Multipath support with cooperative scheduling extensions is available [here](https://github.com/danielpetri1/quiche/tree/nada). Artifacts of that
legacy version are available [here](https://syncandshare.lrz.de/getlink/fiRPsUcbRK2SHQ7REDcvwv/anrw.zip).
