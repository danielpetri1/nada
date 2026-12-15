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

### Post-quantum encryption

By default, the relay enforces TLS 1.3 key agreement using either
`X25519MLKEM768` or `SecP256r1MLKEM768`. Both are hybrid post-quantum groups
that combine ECDHE with [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).

### Multipath resilience

MPQUIC clients can establish redundant paths to the Nada relay.
Should the primary path fail, MASQUE Nada continues forwarding traffic over the extra paths.

### Reliable and unreliable transmission

The relay sends datagrams in QUIC DATAGRAM frames when negotiated and falls
back to DATAGRAM capsules if needed. Use `--substrate reliable` to force
capsules and enable QUIC loss recovery.

CONNECT (TCP) always carries traffic in HTTP/3 DATA frames, regardless of the `--substrate` setting.

### Tunnel prioritization

The relay applies urgency and incrementality values from the request's HTTP `Priority` field.
Response streams are multiplexed by default. 

QUIC DATAGRAM frames are not affected by the prioritization mechanism.

## Deploy and run

Copy the environment template from the repository root:

```sh
cp env-examples.sh env.sh
```

Set `RELAY_CERT` and `RELAY_KEY` in `env.sh` to the paths of your certificate
chain and private key. The template uses `RELAY_PORT` to build the listen
address `RELAY_ADDRESS`, which defaults to `[::1]:443`.

Enable at least one tunnel on the relay. Each flag overrides its corresponding
environment variable. A tunnel stays disabled when both are absent.

| Relay flag | Environment variable | Example value |
| --- | --- | --- |
| `--connect-udp` | `RELAY_CONNECT_UDP` | `53,443` |
| `--connect-tcp` | `RELAY_CONNECT_TCP` | `80,443` |
| `--connect-ip` | `RELAY_CONNECT_IP` | `tun0=192.0.2.11` or `tun0=192.0.2.200/24+203.0.113.100/24` |
| `--connect-ethernet` | `RELAY_CONNECT_ETHERNET` | `tap0` |

The template enables UDP and TCP on destination ports `53,80,443` each.
Repeat a flag or separate ports with commas. Use `all` for every nonzero
port. Empty values are invalid. These lists do not filter traffic inside
IP or Ethernet tunnels. For an IP-only or Ethernet-only relay, leave both
port variables unset.

Install `nada` with `bash build.sh`. Then load the settings into your shell and start the relay:

```bash
source ./env.sh
nada relay
```

Each `nada client` process uses one QUIC connection to the relay.

For CONNECT-UDP, the client listens on `[::1]:18018` by default. Override
this address with `--udp-listen`. The first packet from each local source
IP and port opens a separate request stream. Subsequent packets from that
sender reuse the stream until it has been idle for two minutes. The client
supports up to 256 simultaneous UDP tunnels.

```sh
nada client --bind '[::]:0' --relay '[2001:db8::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --connect-udp '[2001:db8::53]:53'
```

For CONNECT (TCP), each local connection to `[::1]:18018` opens an HTTP/3
CONNECT stream to the configured destination. Use `--tcp-listen` to choose
a different loopback address and port.

```sh
nada client --bind '[::]:0' --relay '[2001:db8::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --connect-tcp '[2001:db8::80]:443'
```

For CONNECT-IP and CONNECT-Ethernet on Linux, see [remote access](docs/linux-tunnels.md)
and [site-to-site VPNs](docs/site-to-site.md) for TUN routing, TAP bridging, and
mutual TLS. Use `nada client --help` and `nada relay --help` for options.

### Experimental features

Cooperative MASQUE extensions are available [here](https://github.com/danielpetri1/quiche/tree/nada).
