# UDP and TCP tunnels

## Relay

The [environment template](../env-examples.sh) enables UDP and TCP on
destination ports `53,80,443`. The following settings in `env.sh` restrict
UDP to port 53 and TCP to port 443.

```sh
export RELAY_CONNECT_UDP="53"
export RELAY_CONNECT_TCP="443"
```

Use `all` to allow every nonzero destination port. To disable a protocol,
unset its variable. The relay requires at least one tunnel. These port
restrictions do not apply to traffic inside IP or Ethernet tunnels.

## Client

Export the [bearer token](authentication.md) as `NADA_TOKEN` on the client.
The following examples assume that the relay is reachable at `relay.example`
and that the client trusts its certificate.

### CONNECT-UDP

Send DNS queries to `[::1]:18018` to have the relay forward them to
`[2001:db8::53]:53`.

```sh
nada client --relay relay.example --connect-udp '[2001:db8::53]:53'
```

Each local source address and port pair opens a separate CONNECT-UDP tunnel.
Use `--udp-listen` to change the local address and port.

### CONNECT (TCP)

Each TCP connection to `[::1]:18018` opens a CONNECT tunnel to
`[2001:db8::80]:443` through the relay.

```sh
nada client --relay relay.example --connect-tcp '[2001:db8::80]:443'
```

Use `--tcp-listen` to change the local address and port.
