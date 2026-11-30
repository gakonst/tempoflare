#!/bin/sh
# Transactions sent to a tl validator over JSON-RPC reach its block builder
# (src-tl/node/val_rpc.tl), offline: drivers/node_valrpc.tl links the voter
# hooks and the builder (node/voter.tl, node/propose.tl, node/mempool.tl) with
# the follower's JSON-RPC as scripts/node-devnet/build-validator.sh does, and
# replays tests/node/rpc_pool's dev chains (tempo v1.18.3), whose raw
# transactions, pool queries and filter polls are "J" lines between blocks.
# The mempool holds only what eth_sendRawTransaction admitted and the pool
# found pending (queued nonce gaps never reach it). Filter ids are mapped to
# the tl node's as tests/node/rpc_filter/run.sh maps them.
#  1. rpc_pool, mode s: before each of the chain's blocks the tl validator
#     proposes on the same parent with its timestamp and beneficiary: every
#     proposal must carry the Rust block's transactions in its order (what
#     the Rust node's pool picked) and give its transactions root, receipts
#     root, logs bloom, gas used and state root (9 of 9, 13 txs); the Rust
#     block is then committed, and all 70 answers must be Rust's byte for
#     byte. Every committed block takes the receipts its verification
#     kept (rx_kept=9 rx_again=0: none executed a second time for them).
#  2. mode o: the tl proposals are committed instead (a chain the tl builder
#     made from its RPC pool): the same transactions and receipts at every
#     height, the same 70 answers, and the full-state follower
#     (drivers/node_follow.tl) imports the 9 blocks with every check ok; each
#     takes the receipts its build kept.
#  3. idle (a chain that mined nothing): its 33 answers are Rust's, then the
#     tl validator builds block 1 from its pool: exactly the transactions
#     Rust's pool reported pending (txpool_status 8, txpool_content's
#     hashes), replacements in place of what they replaced, the queued one
#     left queued (pending 0, queued 1 after it), and the follower imports
#     it ok.
#  4. canary: without the eth_sendRawTransaction lines the proposals carry
#     nothing (so the transactions of 1 came through the RPC).
#  5. older-block proofs: after 2, eth_getProof at every height 0..9 from
#     the tl validator (its history filed by ovl_commit) equals the
#     follower's over the same blocks (filed by state_commit), all results.
#  6. own blocks' hashes kept at the seal (node/pr_hx.tl): in mode o every
#     finalization takes its transactions out of the pool by the hashes
#     pr_seal kept (hx_keep=9 hx_hit=9), and with TL_FIN_HX=0 (none kept,
#     hx_hit=0: each block decoded and hashed again) the pool after every
#     finalization is the same ("mp" lines: live and seen counts, included
#     hashes, the xor of the live entries' hash keys). Canary: TL_FIN_HX=2
#     keeps transaction 0's hash for transaction 1 as well, which must leave
#     a pool that differs after some finalization (block 8, 4 txs).
# usage: tests/node/val_rpc/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/vr"
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/nf" > /dev/null
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL $3"; fail=1; fi; }
# map NAME: rewrites OUT/NAME.in and OUT/NAME.rust to the tl node's filter ids (first pass)
map() {
  "$OUT/vr" < "$OUT/$1.in" | grep '^rpc ' | cut -c5- > "$OUT/$1.tl1"
  sed -n 's/^J //p' "$OUT/$1.in" | jq -r 'if type == "array" then "batch" else .method end' > "$OUT/$1.m"
  head -n "$(wc -l < "$OUT/$1.rust")" "$OUT/$1.tl1" > "$OUT/$1.tl1h"
  paste -d '\t' "$OUT/$1.m" "$OUT/$1.rust" "$OUT/$1.tl1h" | awk -F '\t' '$1 ~ /^eth_new.*Filter$/' | while IFS="$(printf '\t')" read -r m r t; do
    a=$(printf '%s' "$r" | jq -r '.result // empty'); b=$(printf '%s' "$t" | jq -r '.result // empty')
    [ -n "$a" ] && [ -n "$b" ] && printf 's/"%s"/"%s"/g\n' "$a" "$b"
  done > "$OUT/$1.sed"
  sed -i -f "$OUT/$1.sed" "$OUT/$1.in" "$OUT/$1.rust"
}
# answers NAME LOG: the first answers of LOG against OUT/NAME.rust: "<matching>/<total>"
answers() {
  grep '^rpc ' "$2" | cut -c5- | head -n "$(wc -l < "$OUT/$1.rust")" > "$2.tl"
  paste -d '\t' "$OUT/$1.rust" "$2.tl" | awk -F '\t' '{ t++; if ($1 == $2) k++; else if (bad++ < 3) print "mismatch " NR ": rust " substr($1, 1, 200) " tl " substr($2, 1, 200) > "/dev/stderr" } END { printf "%d/%d\n", k, t }'
}
# follower LOG: the genesis lines of OUT/pool.in plus LOG's "O" blocks, imported: its summary
follower() {
  { awk '/^B 1 /{exit} {print}' "$OUT/$2" | grep -v '^[JP] '; sed -n 's/^O //p' "$1"; } | "$OUT/nf" 2>&1 | grep '^summary '
}
D=tests/node/rpc_pool
gzip -dc $D/input.txt.gz > "$OUT/pool.in"
gzip -dc $D/expected.jsonl.gz > "$OUT/pool.rust"
map pool
# 1
"$OUT/vr" < "$OUT/pool.in" > "$OUT/s.log"
S=$(grep '^valrpc ' "$OUT/s.log"); echo "$S"
a=$(answers pool "$OUT/s.log"); echo "answers: $a"
case "$S" in *" proposed=9 propose_ok=9 same_txs=9 same_receipts=9 same_state=9 txs_input=13 txs_built=13 committed=9 commit_fail=0 rpc_sink=13 "*" rx_kept=9 rx_again=0"*) r=ok;; *) r=bad;; esac
[ "$a" = 70/70 ] || r=bad
check "rpc_pool proposals match the Rust blocks" $r "($a)"
# 2
"$OUT/vr" o < "$OUT/pool.in" > "$OUT/o.log"
S=$(grep '^valrpc ' "$OUT/o.log"); echo "$S"
a=$(answers pool "$OUT/o.log"); echo "answers: $a"
F=$(follower "$OUT/o.log" pool.in); echo "$F" | cut -c1-200
case "$S" in *" proposed=9 propose_ok=9 same_txs=9 same_receipts=9 "*" txs_built=13 committed=9 commit_fail=0 "*" own_blocks=9 "*" rx_kept=9 rx_again=0"*) r=ok;; *) r=bad;; esac
[ "$a" = 70/70 ] || r=bad
case "$F" in *" blocks=10 "*" state_ok=9 all_ok=10 "*) ;; *) r=bad;; esac
check "tl-built chain from the RPC pool, imported by the follower" $r "($a)"
# 3
gzip -dc $D/idle/input.txt.gz > "$OUT/idle.in"
gzip -dc $D/idle/expected.jsonl.gz > "$OUT/idle.rust"
map idle
{ echo "P 0"; echo '{"jsonrpc":"2.0","id":901,"method":"txpool_status","params":[]}' | sed 's/^/J /'; } >> "$OUT/idle.in"
"$OUT/vr" < "$OUT/idle.in" > "$OUT/i.log"
S=$(grep '^valrpc ' "$OUT/i.log"); echo "$S"
a=$(answers idle "$OUT/i.log"); echo "answers: $a"
# Rust's pending: the last txpool_status count and txpool_content's hashes
want=$(jq -r 'select(.id == 31) | .result.pending[][].hash' "$OUT/idle.rust" | sort)
wn=$(jq -r 'select(.id == 30) | .result.pending' "$OUT/idle.rust")
got=$(sed -n 's/^ptx //p' "$OUT/i.log" | sort)
miss=$(printf '%s\n' "$want" | while read -r h; do printf '%s\n' "$got" | grep -qx "$h" || echo "$h"; done)
gn=$(printf '%s\n' "$got" | grep -c . || true)
after=$(grep '^rpc ' "$OUT/i.log" | tail -n 1 | cut -c5- | jq -c .result)
F=$(follower "$OUT/i.log" idle.in); echo "$F" | cut -c1-200
echo "built $gn of Rust's pending $(printf '%d' "$wn") (txpool_content shows $(printf '%s\n' "$want" | grep -c .)), missing: [$miss], pool after: $after"
r=ok
[ "$a" = 33/33 ] && [ -z "$miss" ] && [ "$gn" = "$(printf '%d' "$wn")" ] && [ "$after" = '{"pending":"0x0","queued":"0x1"}' ] || r=bad
case "$F" in *" blocks=2 "*" state_ok=1 all_ok=2 "*) ;; *) r=bad;; esac
check "idle pool built into a block as Rust's pool holds it" $r
# 4
grep -v '"eth_sendRawTransaction"' "$OUT/pool.in" > "$OUT/c.in"
S=$("$OUT/vr" < "$OUT/c.in" | grep '^valrpc '); echo "$S"
case "$S" in *" proposed=9 propose_ok=9 same_txs=0 "*" txs_built=0 "*" rpc_sink=0 "*) r=ok;; *) r=bad;; esac
check "canary: no RPC transactions, empty proposals" $r
# 5
for b in 0 1 2 3 4 5 6 7 8 9; do
  for a in 0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 0x70997970c51812dc3a010c7d01b50e0d17dc79c8; do
    printf 'J {"jsonrpc":"2.0","id":%d,"method":"eth_getProof","params":["%s",["0x0","0x1","0x2","0x3"],"0x%x"]}\n' $((500 + b)) "$a" "$b"
  done
done > "$OUT/pf.j"
{ cat "$OUT/pool.in"; cat "$OUT/pf.j"; } > "$OUT/po.in"
"$OUT/vr" o < "$OUT/po.in" | grep '^rpc ' | grep '"id":5[0-9][0-9],' > "$OUT/pv.tl" || true
{ echo "H 0"; awk '/^B 1 /{exit} {print}' "$OUT/pool.in" | grep -v '^[JPH] '; sed -n 's/^O //p' "$OUT/o.log"; cat "$OUT/pf.j"; } | "$OUT/nf" | grep '^rpc ' > "$OUT/pf.tl" || true
np=$(grep -c '"result"' "$OUT/pv.tl" || true)
echo "older-block proofs: $np results of 40, follower's $(grep -c '"result"' "$OUT/pf.tl" || true)"
if [ "$np" = 40 ] && cmp -s "$OUT/pv.tl" "$OUT/pf.tl"; then r=ok; else r=bad; fi
check "eth_getProof at every height: the validator's history equals the follower's" $r ""
# 6
TL_FIN_HX=0 "$OUT/vr" o < "$OUT/pool.in" > "$OUT/o0.log"
TL_FIN_HX=2 "$OUT/vr" o < "$OUT/pool.in" > "$OUT/o2.log"
hx() { grep '^valrpc ' "$1" | grep -o ' hx_keep=[0-9]* hx_hit=[0-9]*'; }
grep '^mp ' "$OUT/o.log" > "$OUT/mp1"; grep '^mp ' "$OUT/o0.log" > "$OUT/mp0"; grep '^mp ' "$OUT/o2.log" > "$OUT/mp2"
echo "kept:$(hx "$OUT/o.log") off:$(hx "$OUT/o0.log") finalizations: $(wc -l < "$OUT/mp1")"
r=ok
[ "$(hx "$OUT/o.log")" = " hx_keep=9 hx_hit=9" ] && [ "$(hx "$OUT/o0.log")" = " hx_keep=0 hx_hit=0" ] || r=bad
[ "$(wc -l < "$OUT/mp1")" = 9 ] && cmp -s "$OUT/mp1" "$OUT/mp0" || r=bad
check "own blocks finalized by the hashes their seal kept, the pool as without them" $r "($(diff "$OUT/mp1" "$OUT/mp0" | head -2 | tr '\n' ' '))"
if [ "$(wc -l < "$OUT/mp2")" = 9 ] && ! cmp -s "$OUT/mp1" "$OUT/mp2"; then r=ok; else r=bad; fi
check "canary: a wrong kept hash leaves the pool different ($(diff "$OUT/mp1" "$OUT/mp2" | sed -n 2p))" $r
if [ $fail = 0 ]; then echo "val_rpc: ok"; else echo "val_rpc: FAIL"; exit 1; fi
