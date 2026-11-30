#!/bin/sh
# T14's beneficiary rule (tempoxyz/tempo crates/evm/src/block.rs
# apply_pre_execution_changes, crates/evm/src/common.rs
# proposer_fee_recipient): from T14 a block whose header carries a consensus
# context must name as its beneficiary the fee recipient ValidatorConfigV2
# holds for the context's proposer key in the parent state, and a proposer
# with no record makes the block invalid. node/import.tl imp_benef_check
# (node/dkg.tl dkg_fee_recipient) refuses such a block with code
# beneficiary; node/propose.tl pr_fee_own sets the proposer's beneficiary
# from the same read.
#  verifier: the live follower (drivers/node_follow.tl, STATE_FILES=full)
#    over tests/node/devnet/t15.txt.gz (Rust tempo's T14/T15-at-genesis
#    devnet, 380 blocks) must import every block; canaries,
#    stopping at their first bad block: block 50's beneficiary changed
#    (one bit), and block 60's proposer key changed (one bit: a key with no
#    record); each must stop at that block with code=beneficiary.
#  proposer: the offline builder (scripts/node-build/bench.sh, CHECK=1) on
#    tests/node/val_full's genesis with T14 and T15 at time 0, through each
#    proposer path: vt_node_propose (prop), the selector and sealer
#    processes (pipe: PIPE=1), the xe kernel (xe: XE=1) and xe's pipeline
#    (xepipe: XE_PIPE=1). Every block it builds names ValidatorConfigV2's
#    first record's key as its proposer and that record's fee recipient
#    (nonzero) as its beneficiary, and the full-state validator imports the
#    whole chain ("RESULT check all_ok=1").
# usage: tests/node/benef/run.sh <tlc>   (from the repository root)
# Env: BENEF_PATHS (proposer paths, default "prop pipe xe xepipe"), W (a
#      work dir to keep; default temporary).
set -eu
TLC=$1
TL0C=${TL0C:-seed/tlc}
export TL0C
if [ -n "${W:-}" ]; then mkdir -p "$W"; else W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fi
fail=0
f() { echo "benef: FAIL $*"; fail=1; }

# ---- verifier ----
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$W/follow" > /dev/null
gzip -dc tests/node/devnet/t15.txt.gz > "$W/t15.txt"
# run <stop at the first bad block: 0|1> <vector file>: the follower's output
run() { { awk '/^B 0 /{exit} {print}' "$2"; echo "Q 1000000 $1"; awk '/^B 0 /{p=1} p' "$2"; } | "$W/follow" 2> /dev/null || :; }
out=$(run 0 "$W/t15.txt")
s=$(echo "$out" | grep '^summary ' || :)
echo "$s" | grep -q ' all_ok=381 ' || f "t15: not every block imported: $s"
# mutate <number> <field: benef|pk> <in> <out>: block <number>'s R line with
# the field's last byte's low bit flipped, its B line dropped (its hash is
# then the sealed header's)
mutate() {
  python3 - "$1" "$2" "$3" "$4" << 'EOF'
import sys
num, field, src, dst = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def item(b, i):  # payload start and end of the RLP item at i
    c = b[i]
    if c < 0x80: return i, i + 1
    if c < 0xb8: return i + 1, i + 1 + c - 0x80
    if c < 0xc0:
        n = c - 0xb7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
    if c < 0xf8: return i + 1, i + 1 + c - 0xc0
    n = c - 0xf7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
def nth(b, lst, k):  # the offset of the k-th item of the list at lst
    i = item(b, lst)[0]
    for _ in range(k): i = item(b, i)[1]
    return i
out, drop, done = [], False, False
for line in open(src):
    w = line.split()
    if w and w[0] == "B" and int(w[1]) == num:
        drop = True; continue
    if drop and w and w[0] == "R":
        b = bytearray.fromhex(w[1][2:] if w[1].startswith("0x") else w[1])
        hdr = nth(b, 0, 0)
        if field == "benef":
            s, e = item(b, nth(b, nth(b, hdr, 3), 2)); assert e - s == 20
        else:
            s, e = item(b, nth(b, nth(b, hdr, 4), 3)); assert e - s == 32
        b[e - 1] ^= 1
        line = "R 0x" + b.hex() + "\n"; drop = False; done = True
    out.append(line)
assert done
open(dst, "w").writelines(out)
EOF
}
mutate 50 benef "$W/t15.txt" "$W/c_benef.txt"
out=$(run 1 "$W/c_benef.txt")
echo "$out" | grep -qE '^blk 50 .* code=beneficiary( |$)' || f "canary_benef: block 50 not refused for its beneficiary: $(echo "$out" | grep '^blk 50 ' | cut -c1-300)"
mutate 60 pk "$W/t15.txt" "$W/c_pk.txt"
out=$(run 1 "$W/c_pk.txt")
echo "$out" | grep -qE '^blk 60 .* code=beneficiary( |$)' || f "canary_pk: block 60 of an unregistered proposer not refused: $(echo "$out" | grep '^blk 60 ' | cut -c1-300)"

# ---- proposer ----
gzip -dc tests/node/val_full/genesis.json.gz | jq '.config.t14Time = 0 | .config.t15Time = 0' > "$W/genesis-t15.json"
# ValidatorConfigV2's first record: validators at keccak(pad(1)) =
# 0xb10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6, +0 its
# public key, +4 bytes 12..31 its fee recipient (node/pc_vc2.tl's layout)
exp=$(python3 - "$W/genesis-t15.json" << 'EOF'
import json, sys
g = json.load(open(sys.argv[1]))
st = {int(k, 16): int(v, 16) for k, v in g["alloc"]["0xcccccccc00000000000000000000000000000001"]["storage"].items()}
base = 0xb10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6
pk = st.get(base, 0).to_bytes(32, "big").hex()
fr = (st.get(base + 4, 0) & ((1 << 160) - 1)).to_bytes(20, "big").hex()
print(pk, fr)
EOF
)
set -- $exp; PK=$1; FR=$2
[ "$FR" != 0000000000000000000000000000000000000000 ] || f "the genesis's first V2 record has no fee recipient"
for p in ${BENEF_PATHS:-prop pipe xe xepipe}; do
  case $p in
    prop) env= ;;
    pipe) env="PIPE=1" ;;
    xe) env="XE=1" ;;
    xepipe) env="XE_PIPE=1" ;;
    *) f "unknown path $p"; continue ;;
  esac
  wd=$W/b-$p; mkdir -p "$wd"
  res=$(env $env W="$wd" ACCOUNTS=200 PER=3 FEED=100 BMS=500 GENESIS="$W/genesis-t15.json" CHECK=1 TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh 2>&1) || { f "$p: bench failed: $(echo "$res" | tail -3)"; continue; }
  echo "$res" | grep -q '^RESULT check all_ok=1' || f "$p: the validator did not import the chain: $(echo "$res" | grep '^RESULT check')"
  chk=$(python3 - "$wd/chain" "$PK" "$FR" << 'EOF'
import sys
src, pk, fr = sys.argv[1], sys.argv[2], sys.argv[3]
def item(b, i):
    c = b[i]
    if c < 0x80: return i, i + 1
    if c < 0xb8: return i + 1, i + 1 + c - 0x80
    if c < 0xc0:
        n = c - 0xb7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
    if c < 0xf8: return i + 1, i + 1 + c - 0xc0
    n = c - 0xf7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
def nth(b, lst, k):
    i = item(b, lst)[0]
    for _ in range(k): i = item(b, i)[1]
    return i
n = bad = txs = 0
for line in open(src):
    w = line.split()
    if not w or w[0] != "R": continue
    b = bytes.fromhex(w[1][2:] if w[1].startswith("0x") else w[1])
    hdr = nth(b, 0, 0)
    s, e = item(b, nth(b, nth(b, hdr, 3), 8))
    if int.from_bytes(b[s:e], "big") == 0: continue
    s, e = item(b, nth(b, nth(b, hdr, 3), 2)); ben = b[s:e].hex()
    s, e = item(b, nth(b, nth(b, hdr, 4), 3)); key = b[s:e].hex()
    s, e = item(b, nth(b, 0, 1)); txs += 1 if e > s else 0
    n += 1
    if ben != fr or key != pk: bad += 1
print(n, bad, txs)
EOF
  )
  set -- $chk
  { [ "${1:-0}" -gt 0 ] && [ "${2:-1}" = 0 ] && [ "${3:-0}" -gt 0 ]; } || f "$p: blocks=$1 wrong_beneficiary_or_proposer=$2 blocks_with_txs=$3"
  echo "benef: $p blocks=$1 wrong=$2 with_txs=$3"
done
if [ $fail = 0 ]; then echo "benef: ok (t15 all 381 blocks, 2 canaries refused, proposer paths: ${BENEF_PATHS:-prop pipe xe xepipe})"; else exit 1; fi
