# IP and Ethernet tunnels on Linux

Nada uses TUN and TAP interfaces to tunnel IP packets and Ethernet frames,
respectively. The following examples connect a single client to a relay.
To connect two LANs, see [site-to-site VPNs](site-to-site.md).

Generate a [bearer token](authentication.md) on the relay and export it as
`NADA_TOKEN` on the client. Both examples assume a certificate for
`relay.example` issued by the CA in `certs/relay-ca.pem`.

## CONNECT-IP remote access VPN

We adapt the [remote access example in RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html#section-8.1)
to IPv6. The relay assigns `2001:db8:18::11` to the client and advertises
`::/0`. The client routes only packets destined for `2001:db8:18:2::2`
through the tunnel.

```text
client ───── (2001:db8:18:1::1) relay.example (2001:db8:18:2::1) ───── (2001:db8:18:2::2) target

nada-client0 (2001:db8:18::11) ═══ CONNECT-IP tunnel ═══ (2001:db8:18::1) nada-ip0
```

### Relay

```sh
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"
sudo ip link set dev nada-ip0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18::1/128 dev nada-ip0
sudo ip -6 route replace 2001:db8:18::11/128 dev nada-ip0
sudo sysctl -w net.ipv6.conf.all.forwarding=1

nada relay --listen '[2001:db8:18:1::1]:443' \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --substrate reliable --connect-ip 'nada-ip0=2001:db8:18::11'
```

### Target

The target sees the client's tunnel address as the source of each packet.
It thus needs a route back to the client via the relay.

```sh
sudo ip -6 route replace 2001:db8:18::11/128 via 2001:db8:18:2::1
```

### Client

```sh
sudo ip tuntap add dev nada-client0 mode tun user "$(id -un)"
sudo ip link set dev nada-client0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18::11/128 dev nada-client0
sudo ip -6 route replace 2001:db8:18:2::2/128 dev nada-client0

nada client --relay '[2001:db8:18:1::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --substrate reliable --connect-ip 'nada-client0=2001:db8:18::11'
```

Once the client logs `CONNECT-IP tunnel established`, check the route and
ping the target from a second shell.

```sh
ip -6 route get 2001:db8:18:2::2
ping -6 -c 3 -I nada-client0 2001:db8:18:2::2
```

The route should list `nada-client0` and the source address `2001:db8:18::11`.

For dual stack, specify both addresses at both ends, e.g.,
`--connect-ip nada-ip0=192.0.2.11+2001:db8:18::11` on the relay.
Each concurrent tunnel requires a separate TUN. Repeat `--connect-ip` on
the relay or list the assignments in `RELAY_CONNECT_IP`, separated by commas.

## CONNECT-Ethernet

CONNECT-Ethernet extends an Ethernet segment to the client. We assign
each TAP an IPv6 address in the same subnet. Neighbor discovery and the
subsequent ping both traverse the tunnel.

### Relay

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link set dev nada-tap0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18:3::1/64 dev nada-tap0 nodad

nada relay --listen '[2001:db8:18:1::1]:443' \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --substrate reliable --connect-ethernet nada-tap0
```

For additional tunnels, repeat `--connect-ethernet` or list the TAP names
in `RELAY_CONNECT_ETHERNET`, separated by commas.

### Client

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link set dev nada-tap0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18:3::2/64 dev nada-tap0 nodad

nada client --relay '[2001:db8:18:1::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --substrate reliable --connect-ethernet nada-tap0
```

Once the client logs `CONNECT-Ethernet tunnel established`, ping the relay
from a second shell.

```sh
ping -6 -c 3 -I nada-tap0 2001:db8:18:3::1
```

### Ethernet framing and MTU

With an MTU of 1280 bytes on both TAPs, the 14-byte Ethernet header brings
the [encapsulated frame](https://datatracker.ietf.org/doc/html/draft-ietf-masque-connect-ethernet#section-6)
to 1294 bytes before HTTP/3 and QUIC overhead. Nada preserves VLAN tags,
which further increase the frame size.

Both examples use `--substrate reliable` to carry packets over a QUIC stream.
With QUIC DATAGRAMs, each packet or frame has to fit in a single datagram.
Nada drops oversized packets and frames.

For Ethernet, `--substrate auto` selects a stream if a full-sized untagged
frame would exceed the datagram limit at setup. With `--substrate unreliable`,
setup fails if the path MTU is still too small after discovery.
