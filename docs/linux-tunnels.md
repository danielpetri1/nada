# IP tunnels on Linux

## Remote access VPN

The full-tunnel example in [RFC 9484, Section 8.1](https://www.rfc-editor.org/rfc/rfc9484.html#section-8.1) assigns
`192.0.2.11` and advertises `0.0.0.0/0`. This walkthrough uses `2001:db8:18::11` as the IPv6 client address. The relay
advertises the address range covered by `::/0`. The client setup adds a host route to the test target.

Site-to-site VPNs are not  supported yet.

Nada's CONNECT-IP relies on Linux TUN interfaces created in advance. Each TUN serves one IP tunnel at a time.

`--connect-ip "TUN=ADDRESS"` entries name the TUN device and the address used by the client.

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
nada relay --listen '[2001:db8:18:1::1]:4433' \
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
and reach the target with the same source IP. Replies follows the target’s route back to the relay and into the tunnel.

## More tunnels

Repeat `--connect-ip` with another TUN and address for each additional concurrent tunnel, or set `RELAY_CONNECT_IP` to
a comma-separated list.

## Protocol details

`--substrate auto` selects QUIC DATAGRAM frames when negotiated and DATAGRAM capsules otherwise. The choice holds for each
tunnel direction. For IPv6, a datagram path must carry a 1280-byte IP packet. Individual packets that exceed the datagram
limit are dropped.

Nada accepts full-tunnel requests at `/.well-known/masque/ip/*/*/` and at `/.well-known/masque/ip`.
It rejects a request for a specific target or IP protocol with HTTP 400.
