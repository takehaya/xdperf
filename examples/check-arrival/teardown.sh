#!/bin/bash
# check-arrival scenario: clean up
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

check_root
for ns in "${NS_GEN}" "${NS_DUT}" "${NS_X}" "${NS_Y}"; do
    ip netns pids "${ns}" 2>/dev/null | xargs -r kill 2>/dev/null || true
    delete_netns "${ns}"
done
rm -rf "${CAPTURE_DIR}"
print_success "check-arrival scenario cleaned up"
