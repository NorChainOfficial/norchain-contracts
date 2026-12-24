#!/usr/bin/env bash
# Deploys the contracts and runs the synthetic demo. Test networks only: the keys below are public.
# Usage: script/local-demo.sh [RPC_URL]     Without a URL it starts its own temporary Anvil chain.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then
  RPC=http://127.0.0.1:8599
  anvil --hardfork cancun --gas-price 0 --block-base-fee-per-gas 0 --port 8599 --silent &
  trap 'kill $!' EXIT
  for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
else
  RPC=$1
fi

key() { cast keccak "norchain local demo $1"; }
GOVERNOR_KEY=$(key governor); EDITOR_KEY=$(key editor); SUBMITTER_KEY=$(key submitter); ATTESTER_KEY=$(key attester)
GOVERNOR=$(cast wallet address "$GOVERNOR_KEY")
export GOVERNOR_KEY EDITOR_KEY SUBMITTER_KEY ATTESTER_KEY GOVERNOR ALLOW_SINGLE_KEY_GOVERNOR=true

# --slow waits for each receipt, which keeps the order right when several accounts send transactions.
flags=(--rpc-url "$RPC" --broadcast --slow --legacy --with-gas-price 0)
out=$(forge script script/Deploy.s.sol --private-key "$GOVERNOR_KEY" "${flags[@]}")
LAND_REGISTRY=$(awk '$1 == "LandRegistry" {print $2; exit}' <<<"$out")
export LAND_REGISTRY
echo "LandRegistry deployed at $LAND_REGISTRY"
forge script script/LocalDemo.s.sol "${flags[@]}" | grep -E "Record retired|COMPLETE"
