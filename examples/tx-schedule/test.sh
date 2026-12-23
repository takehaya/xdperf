#!/bin/bash
# tx-schedule scenario: send with --pps, bursts and Poisson arrivals, record
# when each packet arrives and check the shape of the traffic
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common/udp_scenario.sh"

GAP_BIN="${GAP_BIN:-${REPO_ROOT}/out/bin/xdperf-gap}"
PACKETS="${PACKETS:-2000}"
GAP_LOG="${XDPERF_EXAMPLE_RUNDIR}/gap.log"
GAP_PID=""
GAP_IN=""

cleanup() {
    if [ -n "${GAP_PID}" ]; then
        kill "${GAP_PID}" 2>/dev/null || true
        wait "${GAP_PID}" 2>/dev/null || true
        GAP_PID=""
    fi
    if [ -n "${GAP_IN}" ]; then
        exec {GAP_IN}>&-
        GAP_IN=""
    fi
}
trap cleanup EXIT

# column <name>: value from the CSV row of the last run. Plain bash: paste -d=
# prints nothing with the Rust coreutils of recent Ubuntu releases.
column() {
    local i line row="" names values
    while IFS= read -r line; do row="${line}"; done < "${GAP_LOG}"
    IFS=, read -r -a names <<< "$("${GAP_BIN}" -header)"
    IFS=, read -r -a values <<< "${row}"
    for i in "${!names[@]}"; do
        if [ "${names[i]}" = "$1" ]; then
            echo "${values[i]:-}"
        fi
    done
}

# check <name> <schedule JSON> <column> <min ns> <max ns> [xdperf args...]
# Medians and high quantiles are checked, not maxima: a shared machine may
# stall for milliseconds at any time.
check() {
    local name="$1" schedule="$2" col="$3" min="$4" max="$5" i arrived value
    shift 5
    # xdperf-gap stops at the end of stdin: this script holds the pipe open
    # until cleanup.
    exec {GAP_IN}> >(exec ip netns exec "${NS_RX}" "${GAP_BIN}" -dev "${VETH_RX}" -port "${DST_PORT}" \
        -clock sw -count "${PACKETS}" -schedule "${schedule}" > "${GAP_LOG}" 2>&1)
    GAP_PID=$!
    for i in $(seq 100); do
        grep -q '^ready' "${GAP_LOG}" && break
        if ! kill -0 "${GAP_PID}" 2>/dev/null || [ "$i" -eq 100 ]; then
            print_error "FAIL ${name}: receiver did not start"
            tail -n 5 "${GAP_LOG}"
            return 1
        fi
        sleep 0.1
    done
    if ! ip netns exec "${NS_TX}" "${XDPERF_BIN}" run --device "${VETH_TX}" \
        --plugin simpleudp.go --plugin-path "${PLUGIN_PATH}" --parallelism 1 \
        --count "${PACKETS}" "$@" > "${TX_LOG}" 2>&1; then
        print_error "FAIL ${name}: send failed"
        tail -n 20 "${TX_LOG}"
        return 1
    fi
    # The receiver ends by itself once everything has arrived.
    for i in $(seq 30); do
        kill -0 "${GAP_PID}" 2>/dev/null || break
        sleep 0.1
    done
    cleanup

    arrived="$(column arrived)"
    value="$(column "${col}")"
    print_info "${name}: arrived=${arrived} rate=$(column rate_pps) gap_p50=$(column gap_p50_ns)ns gap_p99=$(column gap_p99_ns)ns max_per_10ms=$(column max_per_10ms) err_p50=$(column err_p50_ns)ns"
    if [ "${arrived}" != "${PACKETS}" ]; then
        print_error "FAIL ${name}: received ${arrived:-no} packets, want ${PACKETS}"
        tail -n 5 "${GAP_LOG}"
        return 1
    fi
    if [ -z "${value}" ] || [ "${value}" -lt "${min}" ] || [ "${value}" -gt "${max}" ]; then
        print_error "FAIL ${name}: ${col}=${value} is outside ${min}..${max} ns"
        return 1
    fi
    print_success "${name}: ${col}=${value} ns (expected ${min}..${max})"
}

# plugin_cfg [schedule JSON]
plugin_cfg() {
    local cfg
    cfg="$(build_cfg)"
    [ $# -eq 0 ] || cfg="${cfg%\}},\"schedule\":$1}"
    echo "${cfg}"
}

rc=0
scenario_preflight || rc=$?
[ "${rc}" -eq 2 ] && exit "${SKIP_EXIT_CODE}"
[ "${rc}" -eq 0 ] || exit 1
if [ ! -x "${GAP_BIN}" ]; then
    print_error "xdperf-gap not found: ${GAP_BIN} (run 'make build' at the repo root)"
    exit 1
fi

# 1000 pps is one packet per millisecond, not a group of packets at a time.
constant='{"pattern":"constant","gap_ns":1000000}'
check "--pps" "${constant}" gap_p50_ns 800000 1200000 --pps 1000 --cfg "$(plugin_cfg)"

# 20 packets 10 us apart, then 20 ms idle: the 99th percentile is an idle gap.
burst='{"pattern":"burst","burst_size":20,"gap_ns":10000,"idle_ns":20000000}'
check "burst" "${burst}" gap_p99_ns 18000000 30000000 --cfg "$(plugin_cfg "${burst}")"

# The median of exponential gaps is ln 2 = 0.69 times the 1 ms mean.
poisson='{"pattern":"poisson","pps":1000,"seed":1}'
check "poisson" "${poisson}" gap_p50_ns 550000 850000 --cfg "$(plugin_cfg "${poisson}")"

print_success "PASS: departure times follow the schedule"
