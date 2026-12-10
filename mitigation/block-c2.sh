#!/usr/bin/env bash
# Example: drop traffic to the lab C2 address on a Linux gateway or host.
# Review before use. Run as root.
set -euo pipefail
C2_IP="217.182.138.150"

iptables -I OUTPUT  -d "$C2_IP" -j DROP     # traffic from this machine
iptables -I FORWARD -d "$C2_IP" -j DROP     # traffic routed through this machine
iptables -L -n | grep "$C2_IP"
