#!/usr/bin/env bash
# Create two network namespaces joined by a veth pair and apply tc-netem on the sender side.
# Usage: sudo scripts/netns_setup.sh [rate_mbit=20] [delay_ms=20] [jitter_ms=4] [loss_pct=0] [limit_pkts=200]
# Needs: iproute2 (ip, tc) and the sch_netem kernel module (default on Ubuntu 24.04).
set -euo pipefail
RATE=${1:-20}; DELAY=${2:-20}; JITTER=${3:-4}; LOSS=${4:-0}; LIMIT=${5:-200}
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
"$(dirname "$0")/netns_teardown.sh" >/dev/null 2>&1 || true
ip netns add bgpse_tx; ip netns add bgpse_rx
ip link add veth_tx type veth peer name veth_rx
ip link set veth_tx netns bgpse_tx; ip link set veth_rx netns bgpse_rx
ip -n bgpse_tx addr add 10.77.0.1/24 dev veth_tx; ip -n bgpse_rx addr add 10.77.0.2/24 dev veth_rx
ip -n bgpse_tx link set lo up;  ip -n bgpse_rx link set lo up
ip -n bgpse_tx link set veth_tx up; ip -n bgpse_rx link set veth_rx up
# netem on the sender egress: rate + delay + jitter + loss.  Reverse path stays clean.
ip netns exec bgpse_tx tc qdisc add dev veth_tx root netem delay ${DELAY}ms ${JITTER}ms loss ${LOSS}% rate ${RATE}mbit limit ${LIMIT}
ip netns exec bgpse_tx tc qdisc show dev veth_tx
echo "ready: tx=10.77.0.1 (bgpse_tx)  rx=10.77.0.2 (bgpse_rx)"
