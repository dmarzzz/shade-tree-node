#!/usr/bin/env bash
# Rust member lifecycle against the real contracts, signed by shadenet's own EIP-1559 signer
# (shadenet::eth), so this is the end-to-end check that it produces transactions a real chain
# accepts. Two ways to run it.
#
# With no arguments, on a fresh Anvil (chain id 31337) with the contracts deployed here:
#
#   shadenet enroll -> register-member (stake) -> member-status (active)
#   -> exit-member (local Groth16 exit proof) -> member-status (exiting)
#   -> time passes the unbonding delay -> withdraw-member (proof bound to the recipient)
#   -> the recipient received the bond
#
# With --record <deployment.json>, against the chain a deployment record names. Nothing is
# started or deployed here: the record's own RPC is a chain somebody else keeps up for the run
# (scripts/fork-lifecycle.mjs keeps an Anvil fork of chain id 1 up and writes the record). The
# client is given the record on every call (`shadenet --network <record>`), the Rust node is
# given the record's values, and the run adds the two steps that need a node:
#
#   stake    two members register, with a key file each; active, bonded as the record's tier
#   prove    a Rust node bound to the record's chain admits a real RLN proof from the first
#            member and relays a payload to a local sink
#   slash    the second member spends one slot twice; the node sends the slash to the chain,
#            the member is gone, and the bounty and the burn are the record's split
#   exit     exit-member with a real Groth16 exit proof; status exiting
#   withdraw refused before the record's unbonding period, paid in full after it
#
# and then checks that no step used anything but the record: see "nothing but the record" at
# the end. --expect-chain <id> fails the run unless the record and its RPC are on that chain.
# SHADENET_REQUIRE_NETNS=1 runs all of it where no network but loopback exists
# (loopback-only.sh), and fails where that cannot be set up.
set -euo pipefail

RECORD=""
EXPECT_CHAIN=""
ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --record) RECORD="${2:?--record needs the path to a deployment.json}"; shift 2 ;;
    --expect-chain) EXPECT_CHAIN="${2:?--expect-chain needs a chain id}"; shift 2 ;;
    *) echo "usage: member-lifecycle-run.sh [--record <deployment.json> [--expect-chain <id>]]" >&2; exit 2 ;;
  esac
done
if [ -n "$EXPECT_CHAIN" ] && [ -z "$RECORD" ]; then
  echo "usage: --expect-chain goes with --record" >&2; exit 2
fi

if [ -n "$RECORD" ]; then TOOLS=(cast curl); else TOOLS=(anvil forge); fi
for tool in "${TOOLS[@]}"; do
  if ! "$tool" --version >/dev/null 2>&1; then
    if [ "${SHADENET_REQUIRE_FOUNDRY:-}" = 1 ]; then
      echo "FAIL: SHADENET_REQUIRE_FOUNDRY=1 requires a working $tool on PATH" >&2
      exit 1
    fi
    echo "SKIP: $tool unavailable on PATH"
    exit 0
  fi
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
SELF="$HERE/$(basename "${BASH_SOURCE[0]}")"

field() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const v=JSON.parse(s);process.stdout.write(String(process.argv[1].split(".").reduce((o,k)=>o[k],v)))})' "$1"; }

if [ -n "$RECORD" ]; then
  [ -f "$RECORD" ] || { echo "FAIL: no record at $RECORD" >&2; exit 1; }
  RECORD="$(cd "$(dirname "$RECORD")" && pwd)/$(basename "$RECORD")"
  URL="$(field admission.roots.staked.rpcUrl < "$RECORD")"
  case "$URL" in
    http://127.0.0.1:*) ;;
    *) echo "FAIL: the record's RPC is $URL. This run moves the chain's clock and funds accounts by fiat, so it only runs against a local chain on http://127.0.0.1:<port>" >&2; exit 1 ;;
  esac
  # Where no network but loopback exists: asked for by CI, and then nothing less will do.
  if [ "${SHADENET_REQUIRE_NETNS:-}" = 1 ] && ! bash "$HERE/loopback-only.sh" --check; then
    exec bash "$HERE/loopback-only.sh" "${URL##*:}" -- bash "$SELF" "${ARGS[@]}"
  fi
fi

WORK="$(mktemp -d)"
LOGS="$WORK/logs"
mkdir -p "$LOGS"
# Anvil's published development accounts (never funded anywhere real).
GAS_KEY="0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
RECIPIENT="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ANVIL_0_ADDRESS="f39fd6e51aad88f6f4ce6ab8827279cfffb92266"

ANVIL_PID=""; NODE_PID=""; SINK_PID=""
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    [ -f "$WORK/deploy.log" ] && { echo "--- deploy log (tail) ---" >&2; tail -n 30 "$WORK/deploy.log" >&2 || true; }
    [ -f "$LOGS/node.log" ] && { echo "--- node log (tail) ---" >&2; tail -n 60 "$LOGS/node.log" >&2 || true; }
  fi
  for pid in "$ANVIL_PID" "$NODE_PID" "$SINK_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM HUP PIPE

if [ -n "${SHADE_TREE_RUST_BIN:-}" ]; then
  SHADENET="$SHADE_TREE_RUST_BIN"
else
  cargo build --locked --manifest-path "$REPO/Cargo.toml" -p shadenet-cli --features live
  SHADENET="$REPO/target/debug/shadenet"
fi

rpc() { curl -fsS -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$URL"; }
balance() { rpc eth_getBalance "[\"$1\",\"latest\"]" | field result; }
# <before> <after> <expected difference, may be negative> <what>
moved() {
  node -e 'const [b,a,want]=process.argv.slice(1,4).map(BigInt); const what=process.argv[4]; if (a-b!==want){console.error(`FAIL: ${what}: moved by ${a-b} wei, expected ${want}`);process.exit(1)} console.log(`${what}: ${want} wei`)' "$1" "$2" "$3" "$4"
}

if [ -z "$RECORD" ]; then
  PORT="${SHADENET_LIFECYCLE_ANVIL_PORT:-18645}"
  URL="http://127.0.0.1:${PORT}"
  anvil --port "$PORT" --silent &
  ANVIL_PID=$!
  for _ in $(seq 1 50); do rpc eth_chainId '[]' >/dev/null 2>&1 && break; sleep 0.2; done

  echo "== deploy StakedReputationSet with the real Groth16 exit-auth verifier =="
  OUT="$REPO/cache/lifecycle-${PORT}.local.json"
  (cd "$REPO" && SHADE_TREE_BOND_WEI=10000000000000000 SHADE_TREE_UNBONDING=300 SHADE_TREE_MIN_UNBONDING=270 \
    SHADE_TREE_DEPLOY_REAL_VERIFIER=1 SHADE_TREE_DEPLOY_OUT="$OUT" SHADE_TREE_RPC_URL="$URL" \
    forge script contracts/script/DeployRegistry.s.sol:DeployRegistry --rpc-url "$URL" --broadcast \
    --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 -vv) > "$WORK/deploy.log" 2>&1
  SET="$(field stakedReputationSet < "$OUT")"
  rm -f "$OUT"
  echo "set: $SET"

  export XDG_CONFIG_HOME="$WORK/xdg/config" XDG_STATE_HOME="$WORK/xdg/state" XDG_CACHE_HOME="$WORK/xdg/cache"
  export SHADENET_SLOT_STATE_DIR="$WORK/slots"
  CLIENT=("$SHADENET")
  COMMON=(--contract "$SET" --rpc-url "$URL")
  LIMIT=8
  UNBONDING=300
  REGISTER_KEY=()
  echo "== enroll + register-member (a loopback RPC on chain id 31337 selects Anvil's key 0) =="
else
  # ------------------------------------------------------------------ from a record
  NETWORK="$(field network < "$RECORD")"
  CHAIN_ID="$(field admission.roots.staked.chainId < "$RECORD")"
  SET="$(field admission.roots.staked.contract < "$RECORD")"
  LIMIT="$(field admission.roots.staked.defaultLimit < "$RECORD")"
  UNBONDING="$(field admission.roots.staked.unbondingSeconds < "$RECORD")"
  DIVISOR="$(field admission.roots.staked.slashRewardDivisor < "$RECORD")"
  EPOCH_SECONDS="$(field ratePolicy.epochSeconds < "$RECORD")"
  TIER_BOND="$(node -e 'const s=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).admission.roots.staked; process.stdout.write(String(s.tiers.find((t)=>t.limit===s.defaultLimit).bondWei))' "$RECORD")"
  REPORTED="$(node -e 'process.stdout.write(String(BigInt(process.argv[1])))' "$(rpc eth_chainId '[]' | field result)")"
  echo "== record $NETWORK: chain id $CHAIN_ID, set $SET, RPC $URL (reports chain id $REPORTED) =="
  [ "$REPORTED" = "$CHAIN_ID" ] || { echo "FAIL: the record names chain $CHAIN_ID and its RPC reports $REPORTED"; exit 1; }
  if [ -n "$EXPECT_CHAIN" ] && [ "$CHAIN_ID" != "$EXPECT_CHAIN" ]; then
    echo "FAIL: the record is on chain $CHAIN_ID, and this run was told to expect chain $EXPECT_CHAIN"; exit 1
  fi

  # Nothing but the record reaches a client: no setting of the caller's, no config file of
  # the user's, no state from another run.
  for name in $(compgen -e); do
    case "$name" in
      SHADE_TREE_RUST_BIN|SHADE_TREE_GATEWAY_CMD|SHADENET_REQUIRE_*) ;;
      SHADE_TREE_*|SHADENET_*) unset "$name" ;;
    esac
  done
  export XDG_CONFIG_HOME="$WORK/xdg/config" XDG_STATE_HOME="$WORK/xdg/state" XDG_CACHE_HOME="$WORK/xdg/cache"
  export SHADENET_SLOT_STATE_DIR="$WORK/slots"
  export NO_COLOR=1
  # Everything this run and its processes print from here on is also kept, to be read at the end.
  exec > >(tee "$LOGS/transcript.log") 2>&1
  CLIENT=("$SHADENET" --network "$RECORD")
  COMMON=()

  # Keys are named on every call. Anvil's published accounts 1 to 4: the two members' funding
  # keys, the node's slash key and an unrelated gas wallet. The bounty receiver and the
  # withdrawal recipient are addresses made up for this run, so nothing else can have paid them.
  MEMBER_B_KEY="0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
  SLASH_KEY="0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
  UNRELATED_KEY="0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
  for account in 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC 0x90F79bf6EB2c4f870365E785982E1f101E93b906 0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65; do
    rpc anvil_setBalance "[\"$account\",\"0x56bc75e2d63100000\"]" >/dev/null
  done
  fresh_address() { node -e 'process.stdout.write("0x"+require("crypto").randomBytes(20).toString("hex"))'; }
  RECIPIENT="$(fresh_address)"
  RECEIVER="$(fresh_address)"
  for address in "$RECIPIENT" "$RECEIVER"; do
    [ "$(rpc eth_getCode "[\"$address\",\"latest\"]" | field result)" = 0x ] && [ "$(balance "$address")" = 0x0 ] || { echo "FAIL: $address is not an empty account"; exit 1; }
  done
  printf '%s\n' "$GAS_KEY" > "$WORK/member-a.key"; printf '%s\n' "$MEMBER_B_KEY" > "$WORK/member-b.key"
  chmod 600 "$WORK/member-a.key" "$WORK/member-b.key"
  REGISTER_KEY=(--key-file "$WORK/member-a.key")
  GAS_KEY="$UNRELATED_KEY"
  echo "== STAKE: enroll + register-member --key-file, tier $LIMIT of the record =="
fi

"${CLIENT[@]}" enroll --limit "$LIMIT" --out "$WORK/identity.json" > "$WORK/leaf.txt"
"${CLIENT[@]}" register-member --identity "$WORK/identity.json" ${REGISTER_KEY[@]+"${REGISTER_KEY[@]}"} ${COMMON[@]+"${COMMON[@]}"}
"${CLIENT[@]}" member-status --identity "$WORK/identity.json" --json ${COMMON[@]+"${COMMON[@]}"} > "$WORK/s1.json"
[ "$(field status < "$WORK/s1.json")" = active ] || { cat "$WORK/s1.json"; echo "FAIL: not active after registration"; exit 1; }
BOND="$(field bondWei < "$WORK/s1.json")"
echo "active with bond $BOND wei"

if [ -n "$RECORD" ]; then
  [ "$BOND" = "$TIER_BOND" ] || { echo "FAIL: the set holds a bond of $BOND wei; the record's tier $LIMIT says $TIER_BOND"; exit 1; }
  [ "$(field limit < "$WORK/s1.json")" = "$LIMIT" ] || { cat "$WORK/s1.json"; echo "FAIL: not staked at the record's tier $LIMIT"; exit 1; }
  "${CLIENT[@]}" enroll --limit "$LIMIT" --out "$WORK/identity-b.json" > "$WORK/leaf-b.txt"
  "${CLIENT[@]}" register-member --identity "$WORK/identity-b.json" --key-file "$WORK/member-b.key"
  "${CLIENT[@]}" member-status --identity "$WORK/identity-b.json" --json > "$WORK/b1.json"
  [ "$(field status < "$WORK/b1.json")" = active ] && [ "$(field bondWei < "$WORK/b1.json")" = "$TIER_BOND" ] || { cat "$WORK/b1.json"; echo "FAIL: the second member is not active with the tier's bond"; exit 1; }
  echo "both members are active on chain $CHAIN_ID, each bonded $TIER_BOND wei (tier $LIMIT of the record)"
  # The node reads one block behind the head (an Anvil never moves its finalized block).
  rpc evm_mine '[]' >/dev/null

  echo "== PROVE: a Rust node bound to chain $CHAIN_ID admits the first member's proof and relays a payload =="
  source "$REPO/scripts/node-bin.sh"
  GATEWAY_CMD="$(shadenet_node_cmd "$REPO")"
  node -e 'const net=require("net"); const s=net.createServer(c=>{c.on("error",()=>{});c.once("data",d=>c.end("lifecycle-sink:"+d))}); s.listen(0,"127.0.0.1",()=>console.log("sink up on 127.0.0.1:"+s.address().port))' > "$WORK/sink.log" 2>&1 &
  SINK_PID=$!
  node "$HERE/wait-log.mjs" "$WORK/sink.log" "sink up on" 15000
  TARGET="$(grep -o '127\.0\.0\.1:[0-9]*' "$WORK/sink.log" | head -1)"
  # The record's own values for the set, its chain and the rate policy; then what a node run
  # without Tor needs said: where to listen, what it may reach, and the slash key.
  node "$HERE/record-env.mjs" "$RECORD" > "$WORK/node.env"
  sed 's/^/  node: /' "$WORK/node.env"
  # shellcheck disable=SC2046
  env $(cat "$WORK/node.env") \
    SHADE_TREE_ADMIT=staked SHADE_TREE_GATEWAY_PORT=0 SHADE_TREE_CONFIRMATIONS=1 \
    SHADE_TREE_LOG_FORMAT=text SHADE_TREE_LOG_LEVEL=debug \
    SHADE_TREE_SLASH_KEY="$SLASH_KEY" SHADE_TREE_SLASH_RECEIVER="$RECEIVER" \
    SHADE_TREE_EGRESS_ALLOW="$TARGET" SHADE_TREE_ALLOW_PRIVATE_TARGETS=1 \
    $GATEWAY_CMD > "$LOGS/node.log" 2>&1 &
  NODE_PID=$!
  node "$HERE/wait-log.mjs" "$LOGS/node.log" "gateway up on" 120000
  GATEWAY="$(grep -o 'gateway up on 127\.0\.0\.1:[0-9]*' "$LOGS/node.log" | head -1 | grep -o '127\.0\.0\.1:[0-9]*')"
  # The node says once which chain its endpoints are held to. Without that line it would read
  # whatever chain the RPC serves.
  if grep -q "not bound to a chain" "$LOGS/node.log"; then echo "FAIL: the node runs unbound: it names no chain"; exit 1; fi
  node "$HERE/wait-log.mjs" "$LOGS/node.log" "every RPC endpoint reports the chain this node is bound to" 60000
  grep "every RPC endpoint reports the chain this node is bound to" "$LOGS/node.log" | grep -Eq "chain=${CHAIN_ID}( |\$)" || { echo "FAIL: the node did not report its RPC endpoints bound to chain $CHAIN_ID"; exit 1; }
  echo "node up on $GATEWAY, every RPC endpoint held to chain $CHAIN_ID"

  # --plain-tcp is the client's debug-build way to reach a node without Tor. --contract names
  # the record's own set, which is what makes the record supply the RPC, the chain id and the
  # deploy block on that path; --block-tag latest because this chain never finalizes.
  EGRESS=("${CLIENT[@]}" egress --plain-tcp "$GATEWAY" --contract "$SET" --block-tag latest --target "$TARGET")
  code=0
  printf 'lifecycle-ping' | "${EGRESS[@]}" --identity "$WORK/identity.json" --stdio > "$WORK/payload.out" 2> "$LOGS/prove.err" || code=$?
  if [ "$code" -ne 0 ] || [ "$(cat "$WORK/payload.out")" != 'lifecycle-sink:lifecycle-ping' ]; then
    cat "$LOGS/prove.err"; echo "FAIL: the proof was not admitted or the payload did not come back (exit $code, got '$(cat "$WORK/payload.out")')"; exit 1
  fi
  echo "admitted; the sink's answer came back through the node: $(cat "$WORK/payload.out")"

  echo "== SLASH: the second member spends slot 0 twice in one epoch =="
  # Both proofs name one epoch (they must share a nullifier) and both must reach the node
  # while it still takes that epoch: the node accepts the current epoch and the one before,
  # so an epoch is good until the end of the one after it. The pair starts in the first
  # SLASH_LEAD seconds of an epoch, or waits for the next one, which leaves it at least
  # 2 * EPOCH_SECONDS - SLASH_LEAD seconds (115 of 120 with the record's 60 s epochs). Each
  # proof took about 20 s on a hosted runner with debug builds.
  SLASH_LEAD=$(( EPOCH_SECONDS / 12 )); [ "$SLASH_LEAD" -ge 2 ] || SLASH_LEAD=2
  into=$(( $(date +%s) % EPOCH_SECONDS ))
  if [ "$into" -ge "$SLASH_LEAD" ]; then sleep $(( EPOCH_SECONDS - into )); fi
  SLASH_STARTED=$(date +%s)
  EPOCH=$(( SLASH_STARTED / EPOCH_SECONDS ))
  SLASH_WINDOW=$(( (EPOCH + 2) * EPOCH_SECONDS - SLASH_STARTED ))
  OVERSPEND=("${EGRESS[@]}" --identity "$WORK/identity-b.json" --epoch "$EPOCH" --slot 0 --unsafe-allow-slot-reuse-for-slashing-tests)
  "${OVERSPEND[@]}" --nonce 00112233445566778899aabbccddeeff > "$LOGS/spend-1.out" 2>&1 || { cat "$LOGS/spend-1.out"; echo "FAIL: the second member's first proof was not admitted"; exit 1; }
  SET_BEFORE="$(balance "$SET")"
  SLASH_FROM="$(rpc eth_blockNumber '[]' | field result)"
  code=0
  "${OVERSPEND[@]}" --nonce ffeeddccbbaa99887766554433221100 > "$LOGS/spend-2.out" 2>&1 || code=$?
  SLASH_TOOK=$(( $(date +%s) - SLASH_STARTED ))
  if [ "$code" -eq 0 ] || ! grep -q "over-spend-slashed" "$LOGS/spend-2.out"; then
    cat "$LOGS/spend-2.out" 2>/dev/null || true
    if [ "$SLASH_TOOK" -ge "$SLASH_WINDOW" ]; then
      echo "FAIL: the two proofs took $SLASH_TOOK s and the node takes their epoch for $SLASH_WINDOW s from the start of the pair: this machine was too slow for the over-spend, which says nothing about the slash"; exit 1
    fi
    echo "FAIL: the second spend of slot 0 was not refused as over-spend-slashed (exit $code)"; exit 1
  fi
  echo "the node refused the second spend: over-spend-slashed (the pair took $SLASH_TOOK s of the $SLASH_WINDOW s the node takes epoch $EPOCH for; $(( SLASH_WINDOW - SLASH_TOOK )) s to spare)"
  status=active
  for _ in $(seq 1 90); do
    "${CLIENT[@]}" member-status --identity "$WORK/identity-b.json" --json > "$WORK/b2.json"
    status="$(field status < "$WORK/b2.json")"
    [ "$status" = active ] || break
    sleep 1
  done
  [ "$status" = absent ] || { cat "$WORK/b2.json"; echo "FAIL: the slash did not land on chain: the member is $status"; exit 1; }
  rpc evm_mine '[]' >/dev/null
  # The split, from the contract's own event and from the two balances it moved.
  BOUNTY="$(node -e 'const [bond,d]=process.argv.slice(1).map(BigInt); process.stdout.write(String(bond/d))' "$TIER_BOND" "$DIVISOR")"
  BURN="$(node -e 'const [bond,d]=process.argv.slice(1).map(BigInt); process.stdout.write(String(bond-bond/d))' "$TIER_BOND" "$DIVISOR")"
  PAYOUT_TOPIC="$(cast keccak 'SlashPayout(uint256,address,uint256,uint256)')"
  RECEIVER_TOPIC="0x000000000000000000000000${RECEIVER#0x}"
  rpc eth_getLogs "[{\"address\":\"$SET\",\"fromBlock\":\"$SLASH_FROM\",\"toBlock\":\"latest\",\"topics\":[\"$PAYOUT_TOPIC\",null,\"$RECEIVER_TOPIC\"]}]" > "$WORK/payout.json"
  node -e '
    const logs = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).result;
    const [burn, bounty] = process.argv.slice(2).map(BigInt);
    if (!Array.isArray(logs) || logs.length !== 1) { console.error(`FAIL: expected one SlashPayout to the receiver, found ${Array.isArray(logs) ? logs.length : "none"}`); process.exit(1); }
    const data = logs[0].data.slice(2);
    const [burned, reward] = [BigInt("0x" + data.slice(0, 64)), BigInt("0x" + data.slice(64, 128))];
    if (burned !== burn || reward !== bounty) { console.error(`FAIL: SlashPayout burned ${burned} and paid ${reward}; the record says ${burn} and ${bounty}`); process.exit(1); }
    console.log(`SlashPayout: burned ${burned} wei, paid the receiver ${reward} wei`);
  ' "$WORK/payout.json" "$BURN" "$BOUNTY"
  moved 0x0 "$(balance "$RECEIVER")" "$BOUNTY" "the receiver holds the bounty, bond / $DIVISOR"
  moved "$SET_BEFORE" "$(balance "$SET")" "-$TIER_BOND" "the set paid out the whole bond (bounty and burn)"
  "${CLIENT[@]}" member-status --identity "$WORK/identity.json" --json > "$WORK/s1b.json"
  [ "$(field status < "$WORK/s1b.json")" = active ] || { cat "$WORK/s1b.json"; echo "FAIL: the first member was touched by the slash"; exit 1; }
  kill "$NODE_PID" 2>/dev/null || true; NODE_PID=""
  kill "$SINK_PID" 2>/dev/null || true; SINK_PID=""
  echo "== EXIT: exit-member (local Groth16 proof, gas from an unrelated wallet) =="
else
  echo "== exit-member (local Groth16 proof, gas from an unrelated wallet) =="
fi

printf '%s\n' "$GAS_KEY" > "$WORK/gas.key"; chmod 600 "$WORK/gas.key"
"${CLIENT[@]}" exit-member --identity "$WORK/identity.json" --key-file "$WORK/gas.key" ${COMMON[@]+"${COMMON[@]}"}
"${CLIENT[@]}" member-status --identity "$WORK/identity.json" --json ${COMMON[@]+"${COMMON[@]}"} > "$WORK/s2.json"
[ "$(field status < "$WORK/s2.json")" = exiting ] || { cat "$WORK/s2.json"; echo "FAIL: not exiting after exit-member"; exit 1; }

echo "== too early: withdraw-member refuses =="
if "${CLIENT[@]}" withdraw-member --identity "$WORK/identity.json" --recipient "$RECIPIENT" --key-file "$WORK/gas.key" ${COMMON[@]+"${COMMON[@]}"} 2>"$WORK/early.err"; then
  echo "FAIL: withdrawal accepted before the unbonding delay"; exit 1
fi
grep -q "still bonded" "$WORK/early.err" || { cat "$WORK/early.err"; echo "FAIL: unexpected early-withdraw error"; exit 1; }

echo "== after the unbonding delay ($UNBONDING s): withdraw-member pays the recipient =="
rpc evm_increaseTime "[$(( UNBONDING + 100 ))]" >/dev/null; rpc evm_mine '[]' >/dev/null
BEFORE="$(balance "$RECIPIENT")"
"${CLIENT[@]}" withdraw-member --identity "$WORK/identity.json" --recipient "$RECIPIENT" --key-file "$WORK/gas.key" ${COMMON[@]+"${COMMON[@]}"}
AFTER="$(balance "$RECIPIENT")"
node -e 'const [b,a,bond]=process.argv.slice(1).map(BigInt); if (a-b!==bond){console.error(`FAIL: recipient gained ${a-b}, expected the bond ${bond}`);process.exit(1)} console.log(`recipient gained exactly the bond: ${bond} wei`)' "$BEFORE" "$AFTER" "$BOND"
"${CLIENT[@]}" member-status --identity "$WORK/identity.json" --json ${COMMON[@]+"${COMMON[@]}"} > "$WORK/s3.json"
[ "$(field status < "$WORK/s3.json")" = absent ] || { cat "$WORK/s3.json"; echo "FAIL: member still present after withdrawal"; exit 1; }

if [ -z "$RECORD" ]; then
  echo "== a loopback RPC on any other chain id gets the funding wallet, never Anvil's key (#478 MN1) =="
  # The same node, told to report Sepolia's and then mainnet's chain id: what a node of one's own
  # on 127.0.0.1 looks like. Without a key the command must quote its own funding wallet (exit 4,
  # unfunded) and must not sign with the public account 0, which is rich on this chain.
  on_chain() { # <chain id> <expected exit code> <text the output must hold> <command...>
    local chain="$1" want="$2" text="$3" code=0; shift 3
    rpc anvil_setChainId "[$chain]" >/dev/null
    "$@" > "$WORK/chain.out" 2>&1 || code=$?
    [ "$code" -eq "$want" ] || { cat "$WORK/chain.out"; echo "FAIL: chain $chain: exit $code, expected $want"; exit 1; }
    grep -q -- "$text" "$WORK/chain.out" || { cat "$WORK/chain.out"; echo "FAIL: chain $chain: output lacks '$text'"; exit 1; }
    if grep -qi "$ANVIL_0_ADDRESS" "$WORK/chain.out"; then cat "$WORK/chain.out"; echo "FAIL: chain $chain: Anvil's account 0 was selected"; exit 1; fi
  }
  "${CLIENT[@]}" enroll --limit "$LIMIT" --out "$WORK/identity-11155111.json" > "$WORK/leaf-11155111.txt"
  "${CLIENT[@]}" enroll --limit "$LIMIT" --out "$WORK/identity-1.json" > "$WORK/leaf-1.txt"
  STAKE=("$SHADENET" register-member --funding-key "$WORK/funding.key" --wait-timeout 0 "${COMMON[@]}")
  # 11155111 is the bundled record's chain, so --contract needs nothing more.
  on_chain 11155111 4 "funding wallet pays" "${STAKE[@]}" --identity "$WORK/identity-11155111.json"
  [ -f "$WORK/funding.key" ] || { echo "FAIL: no funding wallet was created on chain 11155111"; exit 1; }
  # Chain 1 is not the record's: refused at the chain check until it is named.
  on_chain 1 1 "chainId 1 does not match configured chainId 11155111" "${STAKE[@]}" --identity "$WORK/identity-1.json"
  on_chain 1 4 "funding wallet pays" env SHADENET_CHAIN_ID=1 "${STAKE[@]}" --identity "$WORK/identity-1.json"
  # member-status with --contract is held to the record's chain the same way.
  on_chain 1 1 "chainId 1 does not match configured chainId 11155111" "$SHADENET" member-status --identity "$WORK/identity.json" --json "${COMMON[@]}"
  on_chain 31337 0 '"status":"absent"' "$SHADENET" member-status --identity "$WORK/identity.json" --json "${COMMON[@]}"

  echo "== MEMBER LIFECYCLE OK: register, exit, withdraw signed by shadenet::eth on the real contracts =="
  exit 0
fi

echo "== no key named on chain $CHAIN_ID: the funding wallet, never Anvil's key =="
# Anvil's account 0 is rich on this chain too. With no key named the client must quote a
# funding wallet of its own (exit 4, unfunded) and must not sign with the published key,
# which it picks by itself on chain id 31337 only.
"${CLIENT[@]}" enroll --limit "$LIMIT" --out "$WORK/identity-c.json" > "$WORK/leaf-c.txt"
code=0
"${CLIENT[@]}" register-member --identity "$WORK/identity-c.json" --funding-key "$WORK/funding.key" --wait-timeout 0 > "$LOGS/no-key.out" 2>&1 || code=$?
if [ "$code" -ne 4 ] || ! grep -q "funding wallet pays" "$LOGS/no-key.out" || grep -qi "$ANVIL_0_ADDRESS" "$LOGS/no-key.out"; then
  cat "$LOGS/no-key.out"; echo "FAIL: register-member with no key on chain $CHAIN_ID: exit $code, expected 4 with a funding wallet that is not Anvil's account 0"; exit 1
fi
"${CLIENT[@]}" member-status --identity "$WORK/identity-c.json" --json > "$WORK/c1.json"
[ "$(field status < "$WORK/c1.json")" = absent ] || { cat "$WORK/c1.json"; echo "FAIL: an identity was staked with no key named"; exit 1; }
code=0
"${CLIENT[@]}" exit-member --identity "$WORK/identity-c.json" > "$LOGS/no-gas-key.out" 2>&1 || code=$?
if [ "$code" -eq 0 ] || ! grep -q "a gas key is required" "$LOGS/no-gas-key.out"; then
  cat "$LOGS/no-gas-key.out"; echo "FAIL: exit-member with no key did not ask for one (exit $code)"; exit 1
fi

echo "== nothing but the record: no other chain, no other network's record, no other endpoint =="
# Every client call above was given the record and nothing else (the environment was cleared
# of SHADE_TREE_* and SHADENET_* settings first), and the node was given the record's values.
# Everything this run wrote must not name Sepolia or its chain id, which is what the bundled
# record and every default endpoint are on: every text file under the work directory, which
# holds this run's whole output, the node's log, the output of every client call (enroll,
# member-status, egress, the refusals), the identities, the node's settings and whatever the
# client and the node wrote as state. The chain id counts as a number of its own, in decimal
# or as 0xaa36a7, not as the same digits inside a longer number or a hex string.
SEPOLIA=(-e sepolia -e '(^|[^0-9A-Za-z])11155111([^0-9A-Za-z]|$)' -e '(^|[^0-9A-Za-z])0xaa36a7([^0-9A-Za-z]|$)')
NAMED="$(grep -rIilE "${SEPOLIA[@]}" "$WORK" || true)"
if [ -n "$NAMED" ]; then
  while read -r file; do echo "--- ${file#"$WORK"/}"; grep -m 5 -iE "${SEPOLIA[@]}" "$file" | cut -c1-400; done <<< "$NAMED"
  echo "FAIL: a step named Sepolia or its chain id"; exit 1
fi
echo "nothing this run wrote names Sepolia or chain id 11155111: $(find "$WORK" -type f | wc -l | tr -d ' ') files read, $(cat "$LOGS"/* | wc -l | tr -d ' ') lines of output among them"
if bash "$HERE/loopback-only.sh" --check 2>/dev/null; then
  # The same binary with no record given falls back to the record it ships with, which is on
  # Sepolia. Here that cannot work: there is no network to reach its endpoints through. So a
  # step above that had ignored the record would have failed the same way.
  code=0
  "$SHADENET" member-status --identity "$WORK/identity.json" --json > "$WORK/control.txt" 2>&1 || code=$?
  [ "$code" -ne 0 ] || { cat "$WORK/control.txt"; echo "FAIL: with no record given the client still got an answer, so this run could have reached a network other than the record's"; exit 1; }
  echo "control: the client with no record given cannot answer here (exit $code): $(head -c 200 "$WORK/control.txt" | head -1)"
  echo "outbound network: none. Every process of this run was in a namespace with a loopback interface only"
elif [ "${SHADENET_REQUIRE_NETNS:-}" = 1 ]; then
  # Asked for and not there at the end of the run: the run was not what it says it was.
  bash "$HERE/loopback-only.sh" --check || true
  echo "FAIL: SHADENET_REQUIRE_NETNS=1 and this run did not end in a namespace with a loopback interface only"; exit 1
else
  echo "NOTE: outbound network was not blocked in this run (SHADENET_REQUIRE_NETNS=1 on Linux does that); the checks above still hold"
fi

echo "== MEMBER LIFECYCLE OK on $NETWORK (chain id $CHAIN_ID): stake, prove, slash, exit, withdraw, all from the record =="
