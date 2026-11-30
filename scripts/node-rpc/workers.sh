#!/bin/sh
# Read workers (node/rpc_workers.tl) under import, swept over the worker
# count: each <rev> is built as the full-state follower with BALLAST bytes
# of touched memory (a staged copy of rpc_workers.tl allocates it before
# the first generation, so each fork costs what a big follower's does);
# for every k in K and C in C the follower imports devnet_dev with a block
# every GAP seconds after the first 20 while drivers/rpc_bench.tl keeps C
# connections of head reads (block number, latest block, receipts, logs,
# nonce) busy for N requests, revs interleaved at each point. One line per
# run: answered, errors, the worst method's p99, the max (us), requests per
# second and the follower's rwp_ summary.
# usage: scripts/node-rpc/workers.sh <rev>...   (from the repository root)
#   K="4 6 8" C="8 64" N=1000000 BALLAST=1073741824 GAP=0.2 REPS=1
set -eu
K=${K:-4 6 8}; C=${C:-8 64}; N=${N:-1000000}; BALLAST=${BALLAST:-1073741824}
GAP=${GAP:-0.2}; REPS=${REPS:-1}
ROOT=$PWD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
i=0
for rev in "$@"; do
  i=$((i + 1)); S=$W/src$i; mkdir -p "$S"
  git archive "$rev" | tar -xf - -C "$S"
  awk -v b="$BALLAST" '
    !d && $0 == "    rjc_warm();" {
      print "    if rwp_bal == 0 {"; print "        rwp_bal = mmap(" b ");"; print "        let bi = 0;"
      print "        while bi < " b " fuel 1000000000 {"; print "            store64(rwp_bal + bi, bi);"
      print "            bi = bi + 4096;"; print "        }"; print "    }"; d = 1 }
    { print } $0 == "var rwp_gens: u64;" { print "var rwp_bal: u64;" }' \
    "$S/src-tl/node/rpc_workers.tl" > "$W/rw.tl"
  grep -q rwp_bal "$W/rw.tl" || { echo "workers.sh: no ballast seam in $rev" >&2; exit 1; }
  mv "$W/rw.tl" "$S/src-tl/node/rpc_workers.tl"
  (cd "$S" && STATE_FILES=full sh scripts/node-follow/build.sh "$ROOT/tests/crypto/tlc.sh" "$W/follow$i" > /dev/null)
done
sh tests/crypto/tlc.sh build0 src-tl/rt.tl src-tl/lib/mem.tl src-tl/lib/layout.tl src-tl/node/hex.tl src-tl/sys.tl src-tl/drivers/rpc_bench.tl -o "$W/rpc_bench"
D=$ROOT/tests/node/rpc/devnet_dev
cat > "$W/q" <<'EOF'
bn {"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}
blk {"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",true]}
rcpts {"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["latest"]}
logs {"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"latest"}]}
nonce {"jsonrpc":"2.0","id":1,"method":"eth_getTransactionCount","params":["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266","latest"]}
EOF
head -n 1 "$W/q" > "$W/bnq"
run() { # <i> <rev> <k> <C>
  P=$(( 20000 + $(od -An -N2 -tu2 /dev/urandom) % 20000 )); rm -f "$W/done"
  { echo "H $P 0 0 $3"; echo "Q 1000000 0"
    gzip -dc "$D/stream.txt.gz" | awk -v g="$GAP" '$1 == "B" { n++ } n > 20 && $1 == "R" { fflush(); system("sleep " g) } { print }'
    while [ ! -e "$W/done" ]; do sleep 0.1; done; } | "$W/follow$1" > "$W/log" &
  t=0; until "$W/rpc_bench" $P 1 1 1 1 < "$W/bnq" 2> /dev/null | grep -q 0x14; do sleep 0.05; t=$((t + 1)); [ $t -gt 600 ] && break; done
  "$W/rpc_bench" $P "$4" "$N" < "$W/q" > "$W/out" || :
  touch "$W/done"; wait
  awk -v l="$2 k=$3 C=$4" '$1 == "L" { n += $3; e += $4; if ($7 > p) p = $7; if ($8 > m) m = $8 } $1 == "T" { r = $4 }
    END { printf "%s n=%d err=%d worst_p99_us=%s max_us=%s req_s=%s", l, n, e, p, m, r }' "$W/out"
  echo " $(grep -o 'rwp_[a-z_]*=[0-9]*' "$W/log" | tr '\n' ' ')"
}
for rep in $(seq "$REPS"); do
  for k in $K; do for c in $C; do
    i=0
    for rev in "$@"; do i=$((i + 1)); run $i "$rev" $k $c; done
  done; done
done
