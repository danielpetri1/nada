# IP tunnels on Linux

Give Nada one persistent, single-queue TUN per concurrent IP tunnel.
Each interface must be up, use plain packets (no PI or virtio header), and belong to the relay’s operating-system user.
With no TUN configured, Nada serves TCP and UDP only.

For example, prepare a dual-stack point-to-point link owned by the account that will run Nada.

```sh
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"
sudo ip link set dev nada-ip0 up
sudo ip addr add 192.0.2.1 peer 192.0.2.18/32 dev nada-ip0
sudo ip -6 addr add 2001:db8:18::1/128 dev nada-ip0
sudo ip -6 route add 2001:db8:18::2/128 dev nada-ip0
nada relay --connect-ip 'nada-ip0=192.0.2.18+2001:db8:18::2'
```

For IPv6-only service, use `--connect-ip nada-ip0=2001:db8:18::2`. For IPv4-only service, supply just the IPv4 peer.
Repeat `--connect-ip` for additional interfaces, or set comma-separated entries in `RELAY_CONNECT_IP`.
Each session holds its interface until it closes. An occupied pool returns HTTP 503.

CONNECT-IP accepts full-tunnel requests at `/.well-known/masque/ip/*/*/` and the prototype’s `/.well-known/masque/ip`.
It answers RFC 9484 address requests with the configured host addresses and advertises a default route for each configured family. It also recognizes the prototype’s draft capsule types and replies in the requested family.
The relay checks each incoming packet’s source against those addresses. Linux handles the routing and firewall policy.
For IPv6, configure a TUN MTU of at least 1280 bytes. In `auto` mode, Nada selects capsules if the negotiated QUIC DATAGRAM payload cannot carry a 1280-byte IP packet. In `unreliable` mode, that tunnel is refused.

The `--connect-port` allowlist applies to TCP and CONNECT-UDP destinations. Access to networks behind a TUN follows the host’s routing and firewall configuration.

## Test with IPv6 ping across three nodes

Use the client–relay–proxy topology below. Nada terminates CONNECT-IP on the relay, and the proxy node answers the ping using its normal IPv6 stack.

```text
Client TUN                 Nada relay                        Proxy
2001:db8:18::2/128 ─ HTTP/3 ─ nada-ip0 ─ IPv6 forwarding ─ 2001:db8:18:2::2
```

This example assumes the physical links are already configured. On the client-facing link, `relay.example` resolves to `2001:db8:18:1::1` and matches the relay’s TLS certificate. On the relay–proxy link, the relay uses `2001:db8:18:2::1/64` and the proxy uses `2001:db8:18:2::2/64`. Allow UDP port 4433 to the relay and ICMPv6 between the tunnel and proxy.

### Relay

Create the TUN as the user who will run Nada, enable IPv6 forwarding, and start the relay. The return route sends replies for the client into the TUN.

```sh
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"
sudo ip link set dev nada-ip0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18::1/128 dev nada-ip0
sudo ip -6 route replace 2001:db8:18::2/128 dev nada-ip0
sudo sysctl -w net.ipv6.conf.all.forwarding=1

nada relay --listen '[2001:db8:18:1::1]:4433' \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --substrate reliable --connect-ip 'nada-ip0=2001:db8:18::2'
```

### Proxy

Route replies for the client’s tunnel address back through the relay.

```sh
sudo ip -6 route replace 2001:db8:18::2/128 via 2001:db8:18:2::1
```

### Client

Create the client’s TUN as the user who will run `nada-client` from `nada-h3`. Give it the tunnel address and route the proxy through it. Then open the tunnel, trusting the CA that issued the relay’s certificate.

```sh
sudo ip tuntap add dev nada-client0 mode tun user "$(id -un)"
sudo ip link set dev nada-client0 mtu 1280 up
sudo ip -6 addr add 2001:db8:18::2/128 dev nada-client0
sudo ip -6 route replace 2001:db8:18:2::2/128 dev nada-client0

RUST_LOG=info nada-client --bind '[::]:0' --relay '[2001:db8:18:1::1]:4433' \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --tunnel-tls-group X25519MLKEM768 \
    --substrate reliable --connect-ip 'nada-client0=2001:db8:18::2'
```

The client sends CONNECT-IP to `https://relay.example:4433/.well-known/masque/ip/%2A/%2A/` and requests `2001:db8:18::2/128`. With `--substrate reliable` it sends DATAGRAM capsules, matching the relay. It logs `CONNECT-IP tunnel established` once the relay has assigned the address, and holds the tunnel open until interrupted.

From a second shell, check the selected route and ping the proxy.

```sh
ip -6 route get 2001:db8:18:2::2
ping -6 -c 3 -I nada-client0 2001:db8:18:2::2
```

The route should show `dev nada-client0` and `src 2001:db8:18::2`. Three echo replies from `2001:db8:18:2::2` verify forwarding in both directions.
