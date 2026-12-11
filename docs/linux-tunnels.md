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
