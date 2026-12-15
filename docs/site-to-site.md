# Site-to-site VPNs on Linux

Run `nada client` at the branch and `nada relay` at the corporate site. Choose
CONNECT-IP for separate routed networks or CONNECT-Ethernet for a shared
broadcast domain. Both examples use the same outer network.

```text
branch host ── lan0 [branch gateway] ─── QUIC ─── [corporate gateway] lan0 ── corporate host
                         198.51.100.1               198.51.100.2
```

Use existing connectivity between the gateways. Keep the route to the relay
on the outer interface. The examples assume a dedicated, trusted `lan0` on
each gateway. Replace interface names and documentation addresses as needed.
Nada attaches to persistent single-queue devices. Linux handles the routes,
bridges and forwarding. Create each link once, then start the relay before
the client. Stop either process with Ctrl+C.

These examples use mutual TLS. Give the relay a server certificate for
`relay.example` and its private key. Give the branch a client certificate and
its key. Each side needs the other side's issuing CA. Use a dedicated client
CA for the authorized gateway. `--client-ca` applies to the whole listener and
accepts any valid client certificate from that CA. These examples disable tokens
with `--tokens ""` to require mutual TLS. With a token file enabled, either a
valid token or a valid client certificate grants access. Port restrictions on
TCP and UDP do not restrict IP packets or Ethernet frames.

## Routed LANs with CONNECT-IP

[RFC 9484 §8.2, Figure 18](https://www.rfc-editor.org/rfc/rfc9484.html#section-8.2)
uses `/corp` for an unscoped CONNECT-IP request. After the successful response,
both sides send `ADDRESS_ASSIGN` with request ID zero and `ROUTE_ADVERTISEMENT`
for the complete local subnet, with IP protocol zero. Neither side requests
an address first.

| Gateway | Attached LAN | Address offered to the other gateway | Address on its own TUN |
| --- | --- | --- | --- |
| Branch | `192.0.2.0/24` | `192.0.2.200` | `203.0.113.100/32` |
| Corporate | `203.0.113.0/24` | `203.0.113.100` | `192.0.2.200/32` |

Reserve both offered addresses on their LANs. In
`--connect-ip TUN=LOCAL_CIDR+REMOTE_CIDR`, the first address is the
one you offer and the second is the one you expect. Each prefix length
describes the LAN advertised with that address. Reverse the pair on the
other gateway. The current profile supports one pair of disjoint IPv4 or
IPv6 LANs per listener. To serve remote-access clients on the same relay,
repeat `--connect-ip` with a separate TUN or use a comma-separated list in
`RELAY_CONNECT_IP`. The two gateways must agree on both assignments and
ranges. An unexpected or withdrawn assignment or route ends the tunnel.
No received route changes the kernel routing table.

### Corporate gateway

Assume `lan0` already has `203.0.113.1/24`.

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

Assume `lan0` already has `192.0.2.1/24`.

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

### Check the routes in both directions

Use the local gateway as the default router on each host or add these routes.
Permit forwarding between `lan0` and the TUN in the gateways' firewall policy.

```sh
# On the branch host 192.0.2.11
sudo ip route replace 203.0.113.0/24 via 192.0.2.1 mtu 1280
ping -c 3 203.0.113.11

# On the corporate host 203.0.113.11
sudo ip route replace 192.0.2.0/24 via 203.0.113.1 mtu 1280
ping -c 3 192.0.2.11

# On the corporate gateway, use its assigned branch address for maintenance
ping -c 3 -I 192.0.2.200 192.0.2.11
```

The host routes and proxy ARP on the gateways let a LAN host reach the
opposite gateway's assigned address even though that address appears local.
Ordinary host-to-host traffic retains the original addresses. Linux handles
TTL and hop-limit processing as it forwards packets. For IPv6, use `/128`
assignments, `ip -6` routes, IPv6 forwarding and proxy NDP for each offered
address on its local LAN.

## Bridged LANs with CONNECT-Ethernet

The [CONNECT-Ethernet draft §8.2](https://datatracker.ietf.org/doc/html/draft-ietf-masque-connect-ethernet#section-8.2)
uses the same HTTP exchange as remote access. Each gateway bridges its
TAP to its LAN. The tunnel carries Ethernet frames with context ID zero,
including ARP, IPv6 neighbor discovery and VLAN tags. There are no IP
assignment or route capsules.

Use a separate setup from the routed example. On **each gateway**, choose
an unnumbered LAN port. Keep management and QUIC interfaces off the bridge.
Avoid a second Layer 2 path between the sites, which would form a loop.
Match the hosts' MTUs to the TAP MTU. To manage the gateway over this LAN,
put its LAN address on the bridge.

```sh
sudo ip tuntap add dev nada-tap0 mode tap user "$(id -un)"
sudo ip link add nada-br0 type bridge mcast_snooping 0
sudo ip link set dev nada-tap0 mtu 1280 master nada-br0 up
sudo ip link set dev lan0 mtu 1280 master nada-br0 up
sudo ip link set dev nada-br0 up
```

On the corporate gateway, run

```sh
nada relay --listen 198.51.100.2:443 \
    --cert certs/relay-cert.pem --key certs/relay-key.pem \
    --client-ca certs/branch-ca.pem --tokens "" --substrate reliable \
    --connect-ethernet nada-tap0
```

On the branch gateway, run

```sh
nada client --bind 198.51.100.1:0 --relay 198.51.100.2:443 \
    --relay-name relay.example --relay-ca certs/relay-ca.pem \
    --client-cert certs/branch-cert.pem --client-key certs/branch-key.pem \
    --substrate reliable --connect-ethernet nada-tap0
```

Configure `2001:db8:18::2/64` on the branch host and `2001:db8:18::3/64` on
the corporate host. From the branch host, run the following checks.

```sh
ip -6 route get 2001:db8:18::3
ping -6 -s 1232 -c 3 2001:db8:18::3
ip -6 neigh show to 2001:db8:18::3
```

Expect an on-link route and the corporate host's MAC address. The 1232-byte
echo payload fills a 1280-byte IPv6 packet. To test QUIC DATAGRAM frames,
select `--substrate unreliable` on both gateways. Account for the
[frame headers and path MTU](linux-tunnels.md#ethernet-framing-and-mtu).
