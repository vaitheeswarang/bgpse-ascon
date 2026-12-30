#!/usr/bin/env bash
# Remove the namespaces created by netns_setup.sh (the veth pair disappears with them).
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
ip netns del bgpse_tx 2>/dev/null || true
ip netns del bgpse_rx 2>/dev/null || true
echo "removed"
