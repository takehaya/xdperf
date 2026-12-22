#!/bin/bash
# check-arrival scenario: send 16 flows through a DUT that steers them to two
# receivers, capture at both, and compare with expect.json. Then exchange the
# two destinations in the DUT: every count still matches, and only the arrival
# level of "xdperf check arrival" reports the error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

check_root
check_xdperf_built

for ns in "${NS_GEN}" "${NS_DUT}" "${NS_X}" "${NS_Y}"; do
    if ! ip netns pids "${ns}" >/dev/null 2>&1; then
        print_error "netns not found. Run setup.sh first"
        exit 1
    fi
done
if ! command -v tcpdump >/dev/null; then
    print_info "SKIP: tcpdump is not installed"
    exit "${SKIP_EXIT_CODE}"
fi
lf=0
check_live_frames "${NS_GEN}" "${GEN_TX}" || lf=$?
if [ "${lf}" -eq 2 ]; then
    print_error "xdperf probe failed on ${GEN_TX} (not a kernel-support SKIP)"
    exit 1
fi
if [ "${lf}" -eq 1 ]; then
    print_info "SKIP: this kernel does not support XDP live-frames (BPF_PROG_RUN)"
    exit "${SKIP_EXIT_CODE}"
fi

CAPTURE_PIDS=()
cleanup() {
    local pid
    for pid in "${CAPTURE_PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    done
    CAPTURE_PIDS=()
}
trap cleanup EXIT

# steer <table of the low source ports> <table of the high source ports>
steer() {
    local half=$(( (SPORT_LAST - SPORT_FIRST + 1) / 2 ))
    ip netns exec "${NS_DUT}" ip rule del pref 100 2>/dev/null || true
    ip netns exec "${NS_DUT}" ip rule del pref 101 2>/dev/null || true
    ip netns exec "${NS_DUT}" ip rule add pref 100 ipproto udp sport "${SPORT_FIRST}-$(( SPORT_FIRST + half - 1 ))" lookup "$1"
    ip netns exec "${NS_DUT}" ip rule add pref 101 ipproto udp sport "$(( SPORT_FIRST + half ))-${SPORT_LAST}" lookup "$2"
}

# capture <namespace> <device> <pcap file>: returns once tcpdump is listening
capture() {
    local ns="$1" dev="$2" file="$3" i
    ip netns exec "${ns}" tcpdump -i "${dev}" -U -w "${file}" "udp and dst host ${SERVICE_IP}" 2> "${file}.log" &
    CAPTURE_PIDS+=($!)
    for i in $(seq 50); do
        grep -q 'listening on' "${file}.log" && return 0
        sleep 0.1
    done
    print_error "tcpdump did not start on ${dev}"
    cat "${file}.log"
    return 1
}

# send_and_capture <name>: leaves <name>-x.pcap and <name>-y.pcap in CAPTURE_DIR
send_and_capture() {
    local name="$1" dut_mac cfg
    capture "${NS_X}" "${RX_X}" "${CAPTURE_DIR}/${name}-x.pcap"
    capture "${NS_Y}" "${RX_Y}" "${CAPTURE_DIR}/${name}-y.pcap"
    dut_mac="$(ip netns exec "${NS_DUT}" cat "/sys/class/net/${DUT_IN}/address")"
    cfg="{\"src_ip\":\"${GEN_IP}\",\"dst_ip\":\"${SERVICE_IP}\",\"dst_port\":${DST_PORT},\"payload_size\":64,\"is_arp_resolve\":false,\"dst_mac\":\"${dut_mac}\",\"src_port_sweep_start\":${SPORT_FIRST},\"src_port_sweep_end\":${SPORT_LAST}}"
    if ! ip netns exec "${NS_GEN}" "${XDPERF_BIN}" run --device "${GEN_TX}" \
        --plugin "${PLUGIN}" --plugin-path "${PLUGIN_PATH}" --parallelism 1 \
        --count "${COUNT}" --pps "${PPS}" --cfg "${cfg}" > "${TX_LOG}" 2>&1; then
        print_error "FAIL ${name}: send failed (log: ${TX_LOG})"
        tail -n 20 "${TX_LOG}"
        return 1
    fi
    sleep 1 # let the last frames reach the receivers
    cleanup
}

# level <report JSON> <level>: the result of one level of the comparison
level() {
    python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["result"])' "$1" "$2"
}

# expect_levels <name> <total> <flow_counts> <arrival>
expect_levels() {
    local name="$1" report="${CAPTURE_DIR}/$1.json" rc=0 got
    "${XDPERF_BIN}" check arrival --expect "${SCRIPT_DIR}/expect.json" --json \
        --capture "x=${CAPTURE_DIR}/${name}-x.pcap" --capture "y=${CAPTURE_DIR}/${name}-y.pcap" \
        > "${report}" || rc=$?
    got="$(level "${report}" total) $(level "${report}" flow_counts) $(level "${report}" arrival)"
    if [ "${got}" != "$2 $3 $4" ]; then
        print_error "FAIL ${name}: total, flow counts, arrival = ${got}, want $2 $3 $4"
        "${XDPERF_BIN}" check arrival --expect "${SCRIPT_DIR}/expect.json" \
            --capture "x=${CAPTURE_DIR}/${name}-x.pcap" --capture "y=${CAPTURE_DIR}/${name}-y.pcap" || true
        return 1
    fi
    if [ "$4" = ok ] && [ "${rc}" -ne 0 ] || [ "$4" = fail ] && [ "${rc}" -eq 0 ]; then
        print_error "FAIL ${name}: exit status ${rc} does not match the result"
        return 1
    fi
    print_success "${name}: total=$2 flow_counts=$3 arrival=$4"
}

rm -rf "${CAPTURE_DIR}"
mkdir -p "${CAPTURE_DIR}"

steer "${TABLE_X}" "${TABLE_Y}"
send_and_capture intended
expect_levels intended ok ok ok

# The DUT's two destinations exchanged: nothing is lost, so the counts match.
steer "${TABLE_Y}" "${TABLE_X}"
send_and_capture exchanged
expect_levels exchanged ok ok fail

print_success "PASS: only the arrival level sees the exchanged destinations"
