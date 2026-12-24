#!/bin/bash
# examples/check-arrival/common.sh
# Scenario-local parameters (meant to be sourced).

COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" && pwd)"
source "${COMMON_DIR}/test_utils.sh"
source "${COMMON_DIR}/netns.sh"
source "${COMMON_DIR}/veth.sh"

NS_GEN="${NS_GEN:-xdperf-arr-gen}"
NS_DUT="${NS_DUT:-xdperf-arr-dut}"
NS_X="${NS_X:-xdperf-arr-x}"
NS_Y="${NS_Y:-xdperf-arr-y}"
GEN_TX="${GEN_TX:-arr-tx}"
DUT_IN="${DUT_IN:-arr-in}"
DUT_X="${DUT_X:-arr-to-x}"
DUT_Y="${DUT_Y:-arr-to-y}"
RX_X="${RX_X:-arr-x}"
RX_Y="${RX_Y:-arr-y}"

# expect.json is written for these addresses, ports and counts. Change both.
GEN_IP=10.0.1.1
DUT_IN_IP=10.0.1.2
DUT_X_IP=10.0.2.1
RX_X_IP=10.0.2.2
DUT_Y_IP=10.0.3.1
RX_Y_IP=10.0.3.2
SERVICE_IP=10.0.9.9
DST_PORT=10001
SPORT_FIRST=2000
SPORT_LAST=2015
COUNT=1600
# Routing tables of the DUT: one per receiver.
TABLE_X=101
TABLE_Y=102

PPS="${PPS:-2000}"
PLUGIN="${PLUGIN:-simpleudp.go}"
TX_LOG="${TX_LOG:-${XDPERF_EXAMPLE_RUNDIR}/check-arrival-tx.log}"
CAPTURE_DIR="${CAPTURE_DIR:-${XDPERF_EXAMPLE_RUNDIR}/check-arrival}"

SKIP_EXIT_CODE=3
