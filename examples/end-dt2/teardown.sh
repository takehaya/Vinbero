#!/bin/bash
# examples/end-dt2/teardown.sh

set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-dt2-}"

source "${SCRIPT_DIR}/../common/topologies/three_router.sh"

teardown_three_router_topology
# The daemons' state files (their L2 headend circuits).
rm -f /tmp/vinbero_end_dt2_router1_state.json /tmp/vinbero_end_dt2_router3_state.json
