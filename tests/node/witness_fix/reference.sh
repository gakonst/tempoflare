#!/bin/sh
# Completes witness vectors where a deletion collapses a storage branch whose
# remaining child the touched-key proofs do not include: runs the state
# driver, and for each "state_unavailable <n> <k> <addr> 1 <prefix>" grinds a
# slot whose keccak starts with that nibble prefix (drivers/node_state_grind.tl)
# and adds the nodes of eth_getProof(addr, [slot], n-1) as W lines of block n
# in every given vector file (before the block's H line, else its R line,
# so the state driver has them before it opens the block). The driver lists
# every missing sibling of a block, one line each; a fetched sibling can
# unmask a deeper collapse, so it repeats until no block asks, or a round
# asks for exactly what the one before did (the RPC lacks it).
# usage: fetch_witness_fix.sh <rpc> <node_state bin> <grind bin> <state vectors> [more vector files...]
# Pipeline: fetch_witness.sh > mw.txt; fetch_state.sh rpc mw.txt > ms.txt;
# fetch_witness_fix.sh rpc node_state grind ms.txt mw.txt (within the proof
# window). The binaries (C = src-tl/crypto, S = src-tl):
#   tlc build0 $S/rt.tl $S/node/hex.tl $C/keccak.tl $C/keccak_f.tl $S/rlp.tl $S/node/rlp.tl $S/node/vectors.tl \
#     $S/node/iface.tl $S/node/witness.tl $S/node/state_store.tl $S/node/state_api.tl $S/drivers/node_state.tl -o node_state
#   tlc build0 $S/rt.tl $S/node/hex.tl $C/keccak.tl $C/keccak_f.tl $S/rlp.tl $S/node/rlp.tl $S/node/vectors.tl \
#     $S/drivers/node_state_grind.tl -o grind
# PROOF_BATCH (default 40): eth_getProof calls per JSON-RPC batch request.
set -eu
RPC=$1; ST=$2; GR=$3; shift 3
PROOF_BATCH=${PROOF_BATCH:-40}
case "$PROOF_BATCH" in ''|*[!0-9]*|0) echo "PROOF_BATCH must be a positive integer" >&2; exit 2;; esac
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# post_proofs <request array> <response array>: sends the eth_getProof
# requests PROOF_BATCH at a time (each batch retried through the RPC rate limit, up to 60 times) and joins
# the responses; exits if any proof is missing.
post_proofs() {
  n=$(jq length "$1"); i=0; : > "$T/resp"
  while [ "$i" -lt "$n" ]; do
    jq -c ".[$i:$((i + PROOF_BATCH))]" "$1" > "$T/part"
    tries=0
    until curl -sf -m 300 -X POST -H 'content-type: application/json' --data @"$T/part" "$RPC" > "$T/part.out" \
        && jq -e 'all(.[]; .result != null)' "$T/part.out" > /dev/null; do
      tries=$((tries+1)); [ "$tries" -lt 60 ] || { echo "proof fetch failed: $(head -c 300 "$T/part.out")" >&2; exit 1; }; sleep 2
    done
    jq -c '.[]' "$T/part.out" >> "$T/resp"
    i=$((i + PROOF_BATCH))
  done
  jq -s -c . "$T/resp" > "$2"
}
# Accounts and slots the block writes that its prestate lines do not show
# (contracts it creates; slots precompiles write without reading them):
# their proofs at n-1, one request per account: "<n> <addr> <slot,...|->".
awk '$1 == "B" { n = $2; delete a; delete s } $1 == "A" { a[tolower($2)] = 1 } $1 == "S" { s[tolower($2) " " $3] = 1 }
     ($1 == "X" || $1 == "Z") && !(tolower($2) in a) { print n, tolower($2), "-" }
     $1 == "Y" && !((tolower($2) " " $3) in s) { print n, tolower($2), $3 }' "$1" \
  | awk '{ k = $1 " " $2; if (!(k in m)) { o[++c] = k; m[k] = "" } if ($3 != "-") m[k] = m[k] (m[k] == "" ? "" : ",") $3 }
         END { for (i = 1; i <= c; i++) print o[i], (m[o[i]] == "" ? "-" : m[o[i]]) }' > "$T/new"
if [ -s "$T/new" ]; then
  echo "unwitnessed writes: $(wc -l < "$T/new") accounts" >&2
  jq -R -s -c 'def hx: if . < 16 then ["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][.] else ((. / 16 | floor) | hx) + (["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][. % 16]) end;
    split("\n") | map(select(length > 0) | split(" ")) | to_entries | map({jsonrpc: "2.0", id: ((.value[0] | tonumber) * 1000 + .key), method: "eth_getProof",
      params: [.value[1], (if .value[2] == "-" then [] else (.value[2] | split(",") | map("0x" + .)) end), ("0x" + (((.value[0] | tonumber) - 1) | hx))]})' "$T/new" > "$T/req"
  post_proofs "$T/req" "$T/out"
  jq -r '.[] | (.id / 1000 | floor) as $n | .result | (.accountProof[], .storageProof[].proof[]) | "\($n) \(.)"' "$T/out" | awk '!seen[$0]++' > "$T/w"
  for f in "$@"; do
    awk -v W="$T/w" '
      BEGIN { while ((getline l < W) > 0) { split(l, x, " "); w[x[1]] = w[x[1]] "W " x[2] "\n" } }
      $1 == "B" { n = $2; done = 0 }
      ($1 == "H" || $1 == "R") && !done { printf "%s", w[n]; done = 1 }
      { print }' "$f" > "$T/f" && cat "$T/f" > "$f"
  done
fi
# Epoch-boundary blocks ((n + 1) % EPOCH == 0, T8+) end with the system call
# CurrentCommittee(0xc077e0..).setCommitteeMembers(epoch, keys): slot 0 the
# epoch, slot 1 the key count, keys at keccak(1) + i. No tx trace shows it,
# so add its slots' proofs at n-1 (W) and prestate (S) before the block's H
# line, and their values at n (Y) before its R line, for i below the larger
# count of n-1 and n.
EPOCH=${EPOCH:-21600}
CC=0xc077e00000000000000000000000000000000000
getst() { # slot block -> 64 hex digits
  r=""; n=0
  until r=$(curl -sf -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getStorageAt\",\"params\":[\"$CC\",\"$1\",\"$(printf 0x%x "$2")\"]}" "$RPC" | jq -er .result); do
    n=$((n+1)); [ $n -lt 60 ] || { echo "storage fetch failed" >&2; exit 1; }; sleep 2
  done
  printf '%s' "${r#0x}"
}
for n in $(awk -v E="$EPOCH" '$1 == "B" && ($2 + 1) % E == 0 { print $2 }' "$1"); do
  l0=$(( 0x$(getst 0x1 $((n - 1))) )); l1=$(( 0x$(getst 0x1 "$n") ))
  [ "$l1" -gt "$l0" ] && l0=$l1
  slots="0000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000001"
  i=0
  while [ $i -lt "$l0" ]; do
    slots="$slots b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2$(printf '%08x' $((0xb7fa0cf6 + i)))"
    i=$((i + 1))
  done
  : > "$T/cs"; : > "$T/cy"
  for s in $slots; do
    echo "S $CC $s $(getst 0x$s $((n - 1)))" >> "$T/cs"
    echo "Y $CC $s $(getst 0x$s "$n")" >> "$T/cy"
  done
  jq -n -c --arg a "$CC" --arg b "$(printf 0x%x $((n - 1)))" --arg s "$slots" \
    '[{jsonrpc: "2.0", id: 1, method: "eth_getProof", params: [$a, ($s | split(" ") | map("0x" + .)), $b]}]' > "$T/req"
  post "$T/req" "$T/out"
  jq -r '.[] | .result | (.accountProof[], .storageProof[].proof[]) | "W \(.)"' "$T/out" | awk '!seen[$0]++' > "$T/cw"
  echo "epoch boundary $n: committee slots $(wc -l < "$T/cs")" >&2
  for f in "$@"; do
    awk -v N="$n" -v CS="$T/cs" -v CW="$T/cw" -v CY="$T/cy" '
      function cat(f,  l) { while ((getline l < f) > 0) print l; close(f) }
      $1 == "B" { b = $2; pre = 0 }
      b == N && ($1 == "H" || $1 == "R") && !pre { cat(CW); cat(CS); pre = 1 }
      b == N && $1 == "R" { cat(CY) }
      { print }' "$f" > "$T/f" && cat "$T/f" > "$f"
  done
done
round=0
: > "$T/prev"
while :; do
  "$ST" < "$1" | awk '$1 == "state_unavailable" && NF == 6 && $5 == 1 { print "G", $2, "0x" $4, $6 }' | sort -u > "$T/need"
  [ -s "$T/need" ] || break
  if cmp -s "$T/need" "$T/prev"; then echo "round $round: the same $(wc -l < "$T/need") siblings again; giving up" >&2; break; fi
  cp "$T/need" "$T/prev"
  echo "round $round: $(wc -l < "$T/need") collapse siblings" >&2
  # P grinders over disjoint ranges, easy prefixes first; first answer wins
  awk '{ print length($4), $0 }' "$T/need" | sort -n | cut -d' ' -f2- > "$T/need.s"
  nn=$(wc -l < "$T/need.s"); pids=""
  rm -f "$T"/slots.*
  for g in G H I J K L; do
    sed "s/^G /$g /" "$T/need.s" | "$GR" > "$T/slots.$g" & pids="$pids $!"
  done
  # one slot per (block, account, prefix)
  while [ "$(cat "$T"/slots.* | awk '{ print $2, $3, $5 }' | sort -u | wc -l)" -lt "$nn" ]; do sleep 1; done
  kill $pids 2> /dev/null || true
  wait 2> /dev/null || true
  cat "$T"/slots.* | awk 'NF == 5 && !seen[$2 " " $3 " " $5]++' > "$T/slots"
  jq -R -s -c 'def hx: if . < 16 then ["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][.] else ((. / 16 | floor) | hx) + (["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][. % 16]) end;
    split("\n") | map(select(length > 0) | split(" ")) | to_entries | map({jsonrpc: "2.0", id: ((.value[1] | tonumber) * 1000 + .key), method: "eth_getProof",
      params: [.value[2], ["0x" + .value[3]], ("0x" + (((.value[1] | tonumber) - 1) | hx))]})' "$T/slots" > "$T/req"
  post_proofs "$T/req" "$T/out"
  jq -r '.[] | (.id / 1000 | floor) as $n | .result | (.accountProof[], .storageProof[].proof[]) | "\($n) \(.)"' "$T/out" | awk '!seen[$0]++' > "$T/w"
  for f in "$@"; do
    awk -v W="$T/w" '
      BEGIN { while ((getline l < W) > 0) { split(l, x, " "); w[x[1]] = w[x[1]] "W " x[2] "\n" } }
      $1 == "B" { n = $2; done = 0 }
      ($1 == "H" || $1 == "R") && !done { printf "%s", w[n]; done = 1 }
      { print }' "$f" > "$T/f" && cat "$T/f" > "$f"
  done
  round=$((round + 1))
done
"$ST" < "$1" | tail -1 >&2

