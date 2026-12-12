#!/usr/bin/env bash

export RELAY_PORT="443"
export RELAY_ADDRESS="[::1]:${RELAY_PORT}"
export RELAY_CONNECT_PORTS="53,80,443"
export RELAY_CERT="certs/relay-cert.pem"
export RELAY_KEY="certs/relay-key.pem"
export TLS_CURVES_LIST="X25519MLKEM768:SecP256r1MLKEM768"

# Optional QUIC congestion controller: bbr3 (default), cubic, newreno
# export NADA_CC="bbr3"

# Optional SO_RCVBUF request in bytes (0 inherits the host default)
# export RELAY_UDP_RECV_BUFFER=8388608

# Optional Linux CONNECT-IP tunnel interfaces
# export RELAY_CONNECT_IP="nada-ip0=192.0.2.18+2001:db8:18::2"

# Optional mutual TLS and a corporate gateway for the site-to-site example
# export RELAY_CLIENT_CA="certs/branch-ca.pem"
# export RELAY_CONNECT_IP_SITE="nada-site0=203.0.113.100/24,192.0.2.200/24"

# Optional Linux CONNECT-Ethernet TAP interfaces
# export RELAY_CONNECT_ETHERNET="nada-tap0"
