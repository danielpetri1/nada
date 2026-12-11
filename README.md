<h1 align="center">
  <img src="docs/assets/nada-header.svg" alt="∅ Nada" width="360" height="200">
</h1>

Nada is a MASQUE relay that securely tunnels TCP, UDP, IP, and Ethernet over HTTP/3.

## Technology stack

[![DOI 10.1145/3822163.3827938](docs/assets/doi-3822163.3827938.svg)](https://doi.org/10.1145/3822163.3827938)
[![DOI 10.1145/3822163.3827940](docs/assets/doi-3822163.3827940.svg)](https://dl.acm.org/doi/10.1145/3822163.3827940)
[![DOI 10.2313/NET-2026-05-1_10](docs/assets/doi-NET-2026-05-1_10.svg)](https://doi.org/10.2313/NET-2026-05-1_10)

Nada is based on:

- [HTTP/3 CONNECT](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4) (RFC 9114)
- [CONNECT-UDP](https://datatracker.ietf.org/doc/rfc9298/) (RFC 9298)
    - [HTTP/3 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) (RFC 9220)
- [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) (RFC 9484)
- [CONNECT-Ethernet](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-ethernet/) (IETF draft)
- [HTTP Datagrams and the Capsule Protocol](https://datatracker.ietf.org/doc/rfc9297/) (RFC 9297)
- [HTTP/3 stream prioritization](https://datatracker.ietf.org/doc/rfc9218/) (RFC 9218)
- [Multipath QUIC](https://www.rfc-editor.org/info/rfc10069/) (RFC 10069)

Please cite [CITATION.cff](CITATION.cff) if you use Nada in your research.

## Features
### Post-quantum encryption

The relay supports `X25519MLKEM768` and `SecP256r1MLKEM768` for hybrid post-quantum
TLS 1.3 key agreement by default. Both combine ECDHE with
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).


### Cyberresilience

MPQUIC clients can establish redundant paths to the Nada relay.
Should the primary path fail, MASQUE Nada continues forwarding traffic over the extra paths.

### Reliable and unreliable transmission

The relay sends CONNECT-UDP, CONNECT-IP, and CONNECT-Ethernet replies in
QUIC DATAGRAM frames when negotiated and falls back to DATAGRAM capsules if needed.
`--substrate reliable` retrofits QUIC's loss recovery mechanism.

CONNECT (TCP) always carries traffic in HTTP/3 DATA frames, regardless of the `--substrate` setting.

### Tunnel prioritization

The relay applies urgency and incrementality values from the request's HTTP `Priority` field.
Response streams are multiplexed by default. 

QUIC DATAGRAM frames are not affected by the prioritization mechanism.

## Deployment

Copy the environment template from the repository root:

```sh
cp env-examples.sh env.sh
```

Edit `env.sh` for your deployment, setting:

- `RELAY_PORT` to the listen port and `RELAY_ADDRESS` to the full bind address, such as `[::1]:${RELAY_PORT}`.
- `RELAY_CONNECT_PORTS` to the allowed destination ports. Defaults are `53,80,443`. Set `RELAY_CONNECT_PORTS=""`
  to allow every destination port.
- `RELAY_CERT` and `RELAY_KEY` to the paths of your certificate chain and private key.

Install `nada` with `bash build.sh`. Then load the settings into your shell and start the relay:

```bash
source ./env.sh
nada relay
```

On Linux, [configure a TUN or TAP](docs/linux-tunnels.md) to enable CONNECT-IP or CONNECT-Ethernet.
See `nada relay --help` for options and the [documentation](docs/) for more information on how to use Nada.

### Experimental features

Cooperative MASQUE extensions are available [here](https://github.com/danielpetri1/quiche/tree/nada).
