# IP and Ethernet tunnels on Linux

CONNECT-IP and CONNECT-Ethernet use persistent TUN and TAP devices, respectively.

## CONNECT-IP remote access VPN

The full-tunnel example in [RFC 9484, Section 8.1](https://www.rfc-editor.org/rfc/rfc9484.html#section-8.1) assigns
`192.0.2.11` and advertises `0.0.0.0/0`. This walkthrough uses `2001:db8:18::11` as the IPv6 client address. The relay
advertises the address range covered by `::/0`. The client setup adds a host route to the test target.

For routed or bridged LANs and mutual TLS, see [site-to-site VPNs](site-to-site.md).
Before starting the relay, [issue an access code](access-codes.md) in its working
directory. Set `NADA_TOKEN` to the eight words in the client's shell for both examples.

Use `--connect-ip TUN=ADDRESS` for remote access. To assign one IPv4 and one IPv6
address to the same client, join them with `+`, as in `tun0=192.0.2.11+2001:db8:18::11`.
For [site-to-site routing](site-to-site.md#routed-lans-with-connect-ip), supply
two CIDRs of the same address family instead.

### TUN configuration

```text
client ───── (2001:db8:18:1::1) relay.example (2001:db8:18:2::1) ───── (2001:db8:18:2::2) target

nada-client0 (2001:db8:18::11) ═══ CONNECT-IP tunnel ═══ (2001:db8:18::1) nada-ip0
```
At run time the client asks for `2001:db8:18::11`, and the relay confirms it.

### Client

```sh
# Create the TUN, bring it up, and give it the client's end of the tunnel.
sudo ip tuntap add dev nada-client0 mode tun user "$(id -un)"
sudo ip link set dev nada-client0 mtu 1280 up

# The client's end of the tunnel is the address that the relay assigns
sudo ip -6 addr add 2001:db8:18::11/128 dev nada-client0

# Send packets destined to the target into the tunnel
sudo ip -6 route replace 2001:db8:18:2::2/128 dev nada-client0

# Start this after the relay is listening.
nada client --bind '[::]:0' --relay '[2001:db8:18:1::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --substrate reliable --connect-ip 'nada-client0=2001:db8:18::11'
```

The client logs `CONNECT-IP tunnel established` once the relay has assigned the address, and keeps the tunnel open
until interrupted.

### Relay

```sh
# Create the TUN and let the user who will run Nada attach to it.
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"

# Bring the TUN interface up
sudo ip link set dev nada-ip0 mtu 1280 up

# Configure the relay's end of the tunnel
sudo ip -6 addr add 2001:db8:18::1/128 dev nada-ip0

# Send packets for the client's tunnel address into the TUN, where Nada reads them
sudo ip -6 route replace 2001:db8:18::11/128 dev nada-ip0

# Forward IPv6 between the TUN and the target-facing link
sudo sysctl -w net.ipv6.conf.all.forwarding=1

# Listen on the client-facing link and assign 2001:db8:18::11 to the client that gets nada-ip0.
# "reliable" carries tunnel packets on the request stream, whatever the path MTU.
nada relay --listen '[2001:db8:18:1::1]:443' \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --substrate reliable --connect-ip 'nada-ip0=2001:db8:18::11'
```

### Target

```sh
# Reach the client's tunnel address through the relay.
sudo ip -6 route replace 2001:db8:18::11/128 via 2001:db8:18:2::1
```

### Ping

Run these on the client, in a second shell.

```sh
# Expect "dev nada-client0" and "src 2001:db8:18::11".
ip -6 route get 2001:db8:18:2::2

# Expect three replies from 2001:db8:18:2::2.
ping -6 -c 3 -I nada-client0 2001:db8:18:2::2
```

Echo requests leave the client with source `2001:db8:18::11`, cross the tunnel inside the HTTP/3 connection,
and reach the target with the same source IP. Replies follow the target’s route back to the relay and into the tunnel.

### More IP tunnels

Repeat `--connect-ip` with another TUN and address for each additional concurrent tunnel, or set `RELAY_CONNECT_IP` to
a comma-separated list.

### CONNECT-IP protocol details

`--substrate auto` selects QUIC DATAGRAM frames when negotiated and DATAGRAM capsules otherwise. The choice holds for each
tunnel direction. For IPv6, a datagram path must carry a 1280-byte IP packet. Individual packets that exceed the datagram
limit are dropped.

Nada accepts full-tunnel requests at `/.well-known/masque/ip/*/*/` and at `/.well-known/masque/ip`.
It rejects a request for a specific target or IP protocol with HTTP 400.

## CONNECT-Ethernet

The two TAPs form a point-to-point Ethernet link. Configure addresses on the hosts. Ethernet tunnels
start forwarding frames as soon as the relay accepts the request, without an IP address exchange.
The example uses a separate IPv6 subnet and the same outer relay address as the CONNECT-IP example.

### Relay

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link set dev nada-tap0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18:3::1/64 dev nada-tap0 nodad

nada relay --listen '[2001:db8:18:1::1]:443' \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --substrate reliable --connect-ethernet nada-tap0
```

Repeat `--connect-ethernet` for additional TAPs or set `RELAY_CONNECT_ETHERNET` to a comma-separated
list of names. A TAP exposes its Ethernet segment to the connected client.

### Client

Use the relay's certificate name for `--relay-name` and its issuing CA for `--relay-ca`.

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link set dev nada-tap0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18:3::2/64 dev nada-tap0 nodad

nada client --bind '[::]:0' --relay '[2001:db8:18:1::1]:443' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --tunnel-tls-group X25519MLKEM768 --substrate reliable --connect-ethernet nada-tap0
```

After `CONNECT-Ethernet tunnel established`, run `ping -6 -c 3 -I nada-tap0 2001:db8:18:3::1`
in another shell on the client. Neighbor discovery and the echo packets cross the tunnel.

### Ethernet framing and MTU

Nada accepts `/.well-known/masque/ethernet/` with or without the trailing slash.
[Each HTTP Datagram](https://datatracker.ietf.org/doc/html/draft-ietf-masque-connect-ethernet#section-6)
carries context ID zero followed by the frame from its destination MAC through the last byte before
the frame check sequence. VLAN tags are preserved.

With a TAP MTU of 1280, an untagged frame can occupy 1294 bytes before HTTP Datagram and QUIC overhead.
Use matching MTUs on the two TAPs. In `auto` mode, Nada selects capsules at setup if a full untagged
frame cannot fit in a QUIC DATAGRAM. With `--substrate unreliable` on both peers, setup waits for path
MTU discovery and fails if the frame still cannot fit. Once the tunnel uses QUIC DATAGRAMs, oversized
frames are dropped. Use `--substrate reliable` on both peers for larger frames.
