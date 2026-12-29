# Site-to-site VPNs on Linux

In the following examples, we connect a branch office to the corporate
network. With CONNECT-IP, the two LANs retain their respective subnets.
With CONNECT-Ethernet, they share a broadcast domain.

```text
branch host ── lan0 [branch gateway] ─── QUIC ─── [corporate gateway] lan0 ── corporate host
                         198.51.100.1               198.51.100.2
```

Start the relay at the corporate site before starting the client at the
branch. Each gateway uses `lan0` for its LAN and a separate interface for
the QUIC connection. Nada's TCP and UDP port restrictions do not apply
to traffic carried by either tunnel.

Both examples use mutual TLS. The branch verifies the certificate for
`relay.example` against `relay-ca.pem`. The relay accepts any valid client
certificate signed by the CA in `branch-ca.pem`. Use a dedicated CA for
the branch and disable [bearer tokens](authentication.md) with `--tokens ""`.

## Routed LANs with CONNECT-IP

As in [RFC 9484, Section 8.2](https://www.rfc-editor.org/rfc/rfc9484.html#section-8.2),
each gateway advertises its LAN and assigns an address from that LAN to
the other gateway. Reserve `192.0.2.200` and `203.0.113.100` for this purpose.

| Gateway | LAN interface | Address assigned to the other gateway | Local TUN |
| --- | --- | --- | --- |
| Branch | `192.0.2.1/24` | `192.0.2.200` | `203.0.113.100/32` |
| Corporate | `203.0.113.1/24` | `203.0.113.100` | `192.0.2.200/32` |

In `--connect-ip TUN=LOCAL_CIDR+REMOTE_CIDR`, each gateway lists the address
it offers first, followed by the one it expects to receive. The prefix
lengths describe the respective LANs.

Nada supports one pair of disjoint IPv4 or IPv6 subnets per listener.
If either gateway changes or withdraws an address or route, the tunnel
closes. Configure the routes in Linux as shown below. Permit forwarding
between `lan0` and `nada-ip0` in each gateway's firewall.

### Corporate gateway

```sh
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"
sudo ip link set dev nada-ip0 mtu 1280 up
sudo ip addr add 192.0.2.200/32 dev nada-ip0
sudo ip route replace 192.0.2.0/24 dev nada-ip0
sudo ip route replace 203.0.113.100/32 dev nada-ip0
sudo sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.lan0.proxy_arp=1

nada relay --listen 198.51.100.2:443 \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --client-ca certs/branch-ca.pem --tokens "" --substrate reliable \
    --connect-ip 'nada-ip0=203.0.113.100/24+192.0.2.200/24'
```

### Branch gateway

```sh
sudo ip tuntap add dev nada-ip0 mode tun user "$(id -un)"
sudo ip link set dev nada-ip0 mtu 1280 up
sudo ip addr add 203.0.113.100/32 dev nada-ip0
sudo ip route replace 203.0.113.0/24 dev nada-ip0
sudo ip route replace 192.0.2.200/32 dev nada-ip0
sudo sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.lan0.proxy_arp=1

nada client --bind 198.51.100.1:0 --relay 198.51.100.2:443 \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --client-cert certs/branch-cert.pem --client-key certs/branch-key.pem \
    --substrate reliable \
    --connect-ip 'nada-ip0=192.0.2.200/24+203.0.113.100/24'
```

### Connectivity

Unless the hosts already use their respective gateways as default routers,
add a route to the remote LAN.

```sh
# On the branch host 192.0.2.11
sudo ip route replace 203.0.113.0/24 via 192.0.2.1 mtu 1280
ping -c 3 203.0.113.11

# On the corporate host 203.0.113.11
sudo ip route replace 192.0.2.0/24 via 203.0.113.1 mtu 1280
ping -c 3 192.0.2.11

# On the corporate gateway
ping -c 3 -I 192.0.2.200 192.0.2.11
```

In the last example, `192.0.2.200` belongs to the branch subnet. The branch
host thus issues an ARP request for the corporate gateway's tunnel address.
With proxy ARP enabled, the branch gateway answers on its behalf and
forwards the ping reply through the tunnel.

For IPv6, use `/128` on the TUNs, `ip -6` for the routes and enable IPv6
forwarding. Configure proxy NDP on each LAN for the address assigned to
the other gateway.

## Bridged LANs with CONNECT-Ethernet

[Bridging each TAP to its local LAN](https://datatracker.ietf.org/doc/html/draft-ietf-masque-connect-ethernet#section-8.2)
allows hosts at both sites to communicate as if attached to the same switch.
A second Ethernet link between the sites would form a loop.

On both gateways, use a dedicated `lan0` without an IP address. Keep the
management and QUIC interfaces off the bridge. If the gateway needs an
address on the LAN, assign it to `nada-br0`. Set the hosts' MTU to 1280 bytes.

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link add nada-br0 type bridge mcast_snooping 0
sudo ip link set dev nada-tap0 mtu 1280 master nada-br0 up
sudo ip link set dev lan0 mtu 1280 master nada-br0 up
sudo ip link set dev nada-br0 up
```

### Corporate gateway

```sh
nada relay --listen 198.51.100.2:443 \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --client-ca certs/branch-ca.pem --tokens "" --substrate reliable \
    --connect-ethernet nada-tap0
```

### Branch gateway

```sh
nada client --bind 198.51.100.1:0 --relay 198.51.100.2:443 \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --client-cert certs/branch-cert.pem --client-key certs/branch-key.pem \
    --substrate reliable --connect-ethernet nada-tap0
```

### Connectivity

Assign `2001:db8:18::2/64` to the branch host and `2001:db8:18::3/64` to
the corporate host. On the branch host, check the route and ping the
corporate host with a 1280-byte IPv6 packet.

```sh
ip -6 route get 2001:db8:18::3
ping -6 -s 1232 -c 3 2001:db8:18::3
ip -6 neigh show to 2001:db8:18::3
```

The route should be on-link and the neighbor cache should list the
corporate host's MAC address. To use QUIC DATAGRAMs, set
`--substrate unreliable` on both gateways and account for the
[Ethernet header and tunnel overhead](linux-tunnels.md#ethernet-framing-and-mtu).
