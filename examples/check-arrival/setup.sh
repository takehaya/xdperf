#!/bin/bash
# check-arrival scenario: a generator, a forwarding "DUT" namespace that
# steers flows by source port, and two receivers
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

check_root
for ns in "${NS_GEN}" "${NS_DUT}" "${NS_X}" "${NS_Y}"; do
    create_netns "${ns}"
done
create_veth_pair "${GEN_TX}" "${NS_GEN}" "${DUT_IN}" "${NS_DUT}"
create_veth_pair "${DUT_X}" "${NS_DUT}" "${RX_X}" "${NS_X}"
create_veth_pair "${DUT_Y}" "${NS_DUT}" "${RX_Y}" "${NS_Y}"
configure_veth_v4only "${NS_GEN}" "${GEN_TX}" "${GEN_IP}/24"
configure_veth_v4only "${NS_DUT}" "${DUT_IN}" "${DUT_IN_IP}/24"
configure_veth_v4only "${NS_DUT}" "${DUT_X}" "${DUT_X_IP}/24"
configure_veth_v4only "${NS_X}" "${RX_X}" "${RX_X_IP}/24"
configure_veth_v4only "${NS_DUT}" "${DUT_Y}" "${DUT_Y_IP}/24"
configure_veth_v4only "${NS_Y}" "${RX_Y}" "${RX_Y_IP}/24"

ip netns exec "${NS_DUT}" sysctl -qw net.ipv4.ip_forward=1
# One table per receiver; test.sh adds the rules that pick a table per flow.
ip netns exec "${NS_DUT}" ip route add "${SERVICE_IP}/32" via "${RX_X_IP}" dev "${DUT_X}" table "${TABLE_X}"
ip netns exec "${NS_DUT}" ip route add "${SERVICE_IP}/32" via "${RX_Y_IP}" dev "${DUT_Y}" table "${TABLE_Y}"

# The generator transmits via XDP live-frames and the DUT's ingress has no XDP
# program: enable GRO so its NAPI is active (see simpleudp-no-rx-attach).
ip netns exec "${NS_DUT}" ethtool -K "${DUT_IN}" gro on

print_success "Topology ready: ${NS_GEN} -> ${NS_DUT} -> ${NS_X} | ${NS_Y}"
