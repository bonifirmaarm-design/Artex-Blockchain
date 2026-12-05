#!/usr/bin/env bash
# Run a local Artex testnet: every node is a process on 127.0.0.1.
#
#   scripts/local-testnet.sh                      # 4 validators in ./testnet
#   scripts/local-testnet.sh --validators 7 --full-nodes 1 --out /tmp/net
#   scripts/local-testnet.sh --reset              # delete the old chain first
#
# RPC: node0 http://127.0.0.1:8545, node1 :8546, ...; logs in OUT/nodeN.log.
# Ctrl-C stops every node. Set ARTEX_NODE=/path/to/artex-node to skip the
# cargo build.

set -euo pipefail

validators=4
full_nodes=0
out=testnet
block_time=1000
reset=false

usage() {
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --validators) validators=$2; shift 2 ;;
        --full-nodes) full_nodes=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --block-time) block_time=$2; shift 2 ;;
        --reset) reset=true; shift ;;
        -h|--help) usage 0 ;;
        *) echo "unknown option: $1" >&2; usage 1 ;;
    esac
done

root=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${ARTEX_NODE:-}" ]; then
    (cd "$root" && cargo build --release -p artex-node -p artex-wallet)
    ARTEX_NODE=$root/target/release/artex-node
fi
[ -x "$ARTEX_NODE" ] || { echo "artex-node not found at $ARTEX_NODE" >&2; exit 1; }

if $reset; then
    rm -rf "$out"
fi
if [ ! -f "$out/genesis.json" ]; then
    "$ARTEX_NODE" testnet --validators "$validators" --full-nodes "$full_nodes" \
        --out "$out" --block-time "$block_time"
else
    echo "reusing the testnet in $out (use --reset for a new one)"
fi

pids=()
stop() {
    trap - EXIT
    if [ ${#pids[@]} -gt 0 ]; then
        echo "stopping ${#pids[@]} nodes"
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for config in "$out"/node*/config.toml; do
    name=$(basename "$(dirname "$config")")
    "$ARTEX_NODE" run --config "$config" >"$out/$name.log" 2>&1 &
    pids+=($!)
    echo "started $name (pid $!), log $out/$name.log"
done

echo
echo "RPC of node0: http://127.0.0.1:8545 (node1 :8546, ...)"
echo "faucet key:   $out/faucet.key"
echo "explorer:     open explorer/index.html (RPC http://127.0.0.1:8545)"
echo "Ctrl-C to stop."

# Stop everything as soon as any node exits.
status=0
wait -n "${pids[@]}" || status=$?
echo "a node exited (status $status); see the logs in $out" >&2
exit "$status"
