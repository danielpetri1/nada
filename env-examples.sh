#!/usr/bin/env bash

export RELAY_PORT="443"
export RELAY_ADDRESS="[::1]:${RELAY_PORT}"
export RELAY_CERT="certs/relay-cert.pem"
export RELAY_KEY="certs/relay-key.pem"
export RELAY_TOKENS="secrets/tokens.txt"
export TLS_CURVES_LIST="X25519MLKEM768:SecP256r1MLKEM768"

# Enable at least one tunnel. Omit a protocol to disable it.
# Use "all" to allow every nonzero destination port for that protocol.
export RELAY_CONNECT_UDP="53,80,443"
export RELAY_CONNECT_TCP="53,80,443"

# Optional QUIC congestion controller: bbr3 (default), cubic, newreno
# export NADA_CC="bbr3"

# Optional SO_RCVBUF request in bytes (0 inherits the host default)
# export RELAY_UDP_RECV_BUFFER=8388608

# Optional Linux CONNECT-IP remote access. Separate interfaces with commas.
# export RELAY_CONNECT_IP="nada-ip0=192.0.2.18+2001:db8:18::2"

# Optional client certificates as an alternative to access codes
# Set RELAY_TOKENS="" to require only mutual TLS.
# export RELAY_CLIENT_CA="certs/branch-ca.pem"
# export RELAY_CONNECT_IP="nada-site0=203.0.113.100/24+192.0.2.200/24"

# Issue an access code before starting the relay:
# mkdir -p secrets && nada token --tokens secrets/tokens.txt
# An explicitly empty RELAY_TOKENS disables token authentication.

# Optional Linux CONNECT-Ethernet TAP interfaces
# export RELAY_CONNECT_ETHERNET="nada-tap0"
